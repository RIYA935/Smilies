#!/usr/bin/env python3
"""MPC lab: malware checks at the recipient's MPC relays (phase 0: the MPC job is a stub).

Runs on each entry relay as a Postfix after-queue content filter, the way amavisd-new runs
antivirus: the relay accepts a chunk at once, and this program checks it before passing it on.

  mpc-check enqueue -f SENDER -- RECIPIENT...   called by Postfix (pipe transport) for each
      message that arrives on port 25. Removes any X-MPC-Malware header the sender wrote. A
      chunk (X-MPC-ID) for a domain this relay checks is put in the spool for the daemon;
      anything else is passed straight back to Postfix.

  mpc-check serve    the daemon. For each spooled chunk it waits until the domain's other MPC
      relay (the "peer") has the chunk with the same X-MPC-ID, runs the MPC job with it, adds
      an X-MPC-Malware header, removes any attachment the job says to remove, and passes the
      chunk back to Postfix. The relay with role A drives the job; role B answers.

  mpc-check status   lists the spool.

Limits: wait up to partner_wait_seconds for the peer's chunk, and up to job_limit_seconds for
the job; past either, the chunk goes on with result=unchecked.

The header (one per chunk, named after this relay like Authentication-Results):

  X-MPC-Malware: relay.provider-a.test; v=1; id=<X-MPC-ID>; checks=none; removed=; result=<b>,<w>

result holds this relay's shares mod p = 2^61 - 1 of two bits, block and warn; the Outlook
add-in adds the shares of all chunks, so neither relay learns the verdict. The stub job makes
shares of a fixed verdict (stub_verdict in the configuration: pass, warn, block, unchecked or
remove:N), to test the add-in's actions before the real checks exist.

Standard library only. Configuration: /etc/mpc-check.conf (see load_config).
"""
import argparse
import configparser
import email
import email.generator
import email.policy
import io
import json
import logging
import os
import re
import secrets
import socket
import socketserver
import subprocess
import sys
import threading
import time

P = (1 << 61) - 1
HEADER = "X-MPC-Malware"
DEFAULT_CONFIG = "/etc/mpc-check.conf"
EX_TEMPFAIL = 75

log = logging.getLogger("mpc-check")


# --- Configuration ------------------------------------------------------------------------------

class Config:
    def __init__(self):
        self.name = socket.getfqdn()
        self.listen_host = "0.0.0.0"
        self.listen_port = 2600
        self.spool = "/var/spool/mpc-check"
        self.sendmail = "/usr/sbin/sendmail"
        self.partner_wait = 600.0
        self.job_limit = 300.0
        self.poll = 2.0
        self.stub_verdict = "pass"
        self.domains = {}  # domain -> {"peer", "peer_address", "peer_port", "role"}


def load_config(path):
    """INI file:

    [mpc-check]
    name = relay.provider-a.test        ; this relay, as named in X-MPC-Via
    listen = 0.0.0.0:2600               ; for the peer relays
    spool = /var/spool/mpc-check
    partner_wait_seconds = 600
    job_limit_seconds = 300
    stub_verdict = pass                 ; pass | warn | block | unchecked | remove:N

    [domain blue.mpc]                   ; one section per mail domain this relay checks
    peer = relay.provider-b.test
    peer_address = 10.20.3.10
    peer_port = 2600
    role = A                            ; A drives the job (the domain's _mpc1 relay)
    """
    cp = configparser.ConfigParser(inline_comment_prefixes=(";", "#"))
    if not cp.read(path):
        raise SystemExit("mpc-check: can't read " + path)
    c = Config()
    s = cp["mpc-check"] if cp.has_section("mpc-check") else {}
    c.name = s.get("name", c.name).strip().rstrip(".")
    listen = s.get("listen", "%s:%d" % (c.listen_host, c.listen_port))
    c.listen_host, _, port = listen.rpartition(":")
    c.listen_port = int(port)
    c.spool = s.get("spool", c.spool)
    c.sendmail = s.get("sendmail", c.sendmail)
    c.partner_wait = float(s.get("partner_wait_seconds", c.partner_wait))
    c.job_limit = float(s.get("job_limit_seconds", c.job_limit))
    c.poll = float(s.get("poll_seconds", c.poll))
    c.stub_verdict = s.get("stub_verdict", c.stub_verdict).strip().lower()
    for section in cp.sections():
        if not section.startswith("domain "):
            continue
        d = cp[section]
        role = d.get("role", "").strip().upper()
        if role not in ("A", "B"):
            raise SystemExit("mpc-check: [%s] role must be A or B" % section)
        c.domains[section[len("domain "):].strip().lower()] = {
            "peer": d.get("peer", "").strip().rstrip("."),
            "peer_address": d.get("peer_address", "").strip(),
            "peer_port": int(d.get("peer_port", "2600")),
            "role": role,
        }
    return c


# --- Message handling ---------------------------------------------------------------------------

def split_message(data):
    """(header block including its final line break, body); the separator line stays in body."""
    m = re.search(rb"\r?\n\r?\n", data)
    if not m:
        return data, b""
    end = data.index(b"\n", m.start()) + 1  # just after the last header line's line break
    return data[:end], data[end:]


def header_fields(block):
    """The header block as a list of fields, each with its folded lines."""
    fields = []
    for line in block.splitlines(keepends=True):
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1] += line
        else:
            fields.append(line)
    return fields


def strip_header(data, name):
    """Removes every field called name (any case), with its folded lines."""
    block, body = split_message(data)
    prefix = name.lower().encode() + b":"
    kept = [f for f in header_fields(block) if not f.lower().startswith(prefix)]
    return b"".join(kept) + body


def get_header(data, name):
    """First value of the field called name, unfolded, or None."""
    block, _ = split_message(data)
    prefix = name.lower().encode() + b":"
    for f in header_fields(block):
        if f.lower().startswith(prefix):
            value = f[len(prefix):].decode("utf-8", "replace")
            return re.sub(r"\r?\n[ \t]+", " ", value).strip()
    return None


def add_header(data, name, value):
    """Puts "name: value" at the top, as a trace header (like Received)."""
    newline = b"\r\n" if b"\r\n" in data[:2000] else b"\n"
    return ("%s: %s" % (name, value)).encode() + newline + data


def remove_attachments(data, numbers):
    """Removes the share files of the given attachments (smilies-att-N.bin) from the chunk.
    Returns (new data, numbers actually found)."""
    if not numbers:
        return data, []
    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    wanted = {"smilies-att-%d.bin" % n: n for n in numbers}
    found = []

    def prune(part):
        if not part.is_multipart():
            return
        payload = part.get_payload()
        keep = []
        for sub in payload:
            fname = (sub.get_filename() or "").lower()
            if fname in wanted:
                found.append(wanted[fname])
                continue
            prune(sub)
            keep.append(sub)
        part.set_payload(keep)

    prune(msg)
    if not found:
        return data, []
    out = io.BytesIO()
    # max_line_length=0: write the other headers back as they were, without refolding them.
    email.generator.BytesGenerator(out, mangle_from_=False, policy=email.policy.compat32.clone(max_line_length=0)).flatten(msg)
    return out.getvalue(), sorted(found)


def header_value(config, mpc_id, result, removed, checks):
    return "%s; v=1; id=%s; checks=%s; removed=%s; result=%s" % (
        config.name, mpc_id, checks, ",".join(str(n) for n in removed), result)


def reinject(config, sender, recipients, data):
    """Passes the message back to Postfix (sendmail -> pickup; no content filter there)."""
    cmd = [config.sendmail, "-G", "-i", "-f", sender or "<>", "--"] + list(recipients)
    r = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if r.returncode != 0:
        raise RuntimeError("sendmail exited %d: %s" % (r.returncode, r.stderr.decode("utf-8", "replace").strip()))


# --- Spool --------------------------------------------------------------------------------------

def safe_id(mpc_id):
    return re.sub(r"[^A-Za-z0-9._-]", "_", mpc_id)[:200]


class Spool:
    """queue/<key>.json + queue/<key>.eml: chunks waiting; verdicts/<domain>__<id>.json."""

    def __init__(self, root):
        self.root = root
        self.queue = os.path.join(root, "queue")
        self.verdicts = os.path.join(root, "verdicts")
        os.makedirs(self.queue, exist_ok=True)
        os.makedirs(self.verdicts, exist_ok=True)

    def add(self, meta, data):
        key = "%d-%s" % (time.time() * 1000, secrets.token_hex(6))
        tmp = os.path.join(self.queue, "." + key)
        with open(tmp + ".eml", "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp + ".eml", os.path.join(self.queue, key + ".eml"))
        with open(tmp + ".json", "w") as f:
            json.dump(meta, f)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp + ".json", os.path.join(self.queue, key + ".json"))  # visible last
        return key

    def items(self):
        out = []
        for name in sorted(os.listdir(self.queue)):
            if name.startswith(".") or not name.endswith(".json"):
                continue
            key = name[:-5]
            try:
                with open(os.path.join(self.queue, name)) as f:
                    out.append((key, json.load(f)))
            except (OSError, ValueError):
                continue
        return out

    def data(self, key):
        with open(os.path.join(self.queue, key + ".eml"), "rb") as f:
            return f.read()

    def remove(self, key):
        for ext in (".json", ".eml"):
            try:
                os.unlink(os.path.join(self.queue, key + ext))
            except FileNotFoundError:
                pass

    def has(self, domain, mpc_id):
        return any(m["domain"] == domain and m["id"] == mpc_id for _, m in self.items())

    def _vpath(self, domain, mpc_id):
        return os.path.join(self.verdicts, "%s__%s.json" % (safe_id(domain), safe_id(mpc_id)))

    def verdict(self, domain, mpc_id):
        try:
            with open(self._vpath(domain, mpc_id)) as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def save_verdict(self, domain, mpc_id, verdict):
        path = self._vpath(domain, mpc_id)
        with open(path + ".tmp", "w") as f:
            json.dump(verdict, f)
        os.rename(path + ".tmp", path)

    def expire_verdicts(self, max_age=86400):
        now = time.time()
        for name in os.listdir(self.verdicts):
            path = os.path.join(self.verdicts, name)
            try:
                if now - os.path.getmtime(path) > max_age:
                    os.unlink(path)
            except OSError:
                pass


# --- The MPC job (phase 0: a stub) ---------------------------------------------------------------

def stub_job(config):
    """Shares of a fixed verdict: (result for A, result for B, removed, checks).

    Replaced stage by stage by the real MPC job, which A and B run together over the peer
    connection. The relays never see the verdict bits in shares mode; here A picks them from the
    configuration, which is fine for a stub that checks nothing."""
    mode = config.stub_verdict
    removed = []
    if mode == "unchecked":
        return "unchecked", "unchecked", [], "none"
    if mode.startswith("remove:"):
        removed = sorted({int(n) for n in mode[len("remove:"):].split(",") if n.strip()})
        bits = (0, 0)
    else:
        bits = {"pass": (0, 0), "warn": (0, 1), "block": (1, 0)}.get(mode)
        if bits is None:
            log.warning("unknown stub_verdict %r; using pass", mode)
            bits = (0, 0)
    r_block, r_warn = secrets.randbelow(P), secrets.randbelow(P)
    a = "%d,%d" % (r_block, r_warn)
    b = "%d,%d" % ((bits[0] - r_block) % P, (bits[1] - r_warn) % P)
    return a, b, removed, "none"


# --- Peer protocol: one JSON line each way per connection ----------------------------------------

def ask_peer(peer, request, timeout=10.0):
    with socket.create_connection((peer["peer_address"], peer["peer_port"]), timeout=timeout) as s:
        s.sendall((json.dumps(request) + "\n").encode())
        f = s.makefile("rb")
        line = f.readline()
    if not line:
        raise ConnectionError("no answer from " + peer["peer"])
    return json.loads(line)


class PeerHandler(socketserver.StreamRequestHandler):
    def handle(self):
        daemon = self.server.daemon
        address = self.client_address[0]
        try:
            request = json.loads(self.rfile.readline(65536) or b"{}")
            domain = str(request.get("domain", "")).lower()
            peer = daemon.config.domains.get(domain)
            if peer is None or peer["peer_address"] != address:
                log.warning("refused a request from %s for domain %r", address, domain)
                return
            if peer["role"] != "B":
                self.reply({"error": "this relay drives the job for " + domain})
                return
            mpc_id = str(request.get("id", ""))
            op = request.get("op")
            if op == "have":
                self.reply({"have": daemon.spool.has(domain, mpc_id) or daemon.spool.verdict(domain, mpc_id) is not None})
            elif op == "verdict":
                verdict = {"result": str(request["result"]), "removed": [int(n) for n in request.get("removed", [])],
                           "checks": str(request.get("checks", "")), "at": time.time()}
                if not re.fullmatch(r"unchecked|pass|warn|block|\d+,\d+", verdict["result"]):
                    self.reply({"error": "bad result"})
                    return
                daemon.spool.save_verdict(domain, mpc_id, verdict)
                self.reply({"ok": True})
                daemon.wake.set()
            else:
                self.reply({"error": "unknown op"})
        except Exception as e:  # never let one bad request stop the server
            log.warning("bad request from %s: %s", address, e)

    def reply(self, obj):
        self.wfile.write((json.dumps(obj) + "\n").encode())


class PeerServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Daemon:
    def __init__(self, config):
        self.config = config
        self.spool = Spool(config.spool)
        self.wake = threading.Event()
        self.stop = threading.Event()

    def release(self, key, meta, verdict):
        data = self.spool.data(key)
        removed = verdict.get("removed", [])
        if removed:
            data, found = remove_attachments(data, removed)
            missing = sorted(set(removed) - set(found))
            if missing:
                log.warning("id=%s: attachment(s) %s to remove were not in the chunk", meta["id"], missing)
        value = header_value(self.config, meta["id"], verdict["result"], removed, verdict.get("checks", ""))
        data = add_header(data, HEADER, value)
        reinject(self.config, meta["sender"], meta["recipients"], data)
        self.spool.remove(key)
        log.info("id=%s domain=%s passed on after %.1fs: %s", meta["id"], meta["domain"], time.time() - meta["arrived"], value)

    def step(self):
        now = time.time()
        for key, meta in self.spool.items():
            domain, mpc_id = meta["domain"], meta["id"]
            peer = self.config.domains.get(domain)
            try:
                verdict = self.spool.verdict(domain, mpc_id)
                if verdict is not None and verdict.get("state", "done") == "done":
                    self.release(key, meta, verdict)
                    continue
                if peer is None or now - meta["arrived"] > self.config.partner_wait:
                    log.warning("id=%s: no result from the peer relay in time; passing it on unchecked", mpc_id)
                    self.release(key, meta, {"result": "unchecked", "removed": [], "checks": ""})
                    continue
                if peer["role"] != "A":
                    continue  # B waits for A's verdict
                if verdict is None:
                    if not ask_peer(peer, {"op": "have", "domain": domain, "id": mpc_id}).get("have"):
                        continue
                    started = time.time()
                    mine, theirs, removed, checks = stub_job(self.config)
                    if time.time() - started > self.config.job_limit:
                        mine = theirs = "unchecked"
                    verdict = {"result": mine, "removed": removed, "checks": checks, "at": now,
                               "state": "sending", "peer_result": theirs}
                    self.spool.save_verdict(domain, mpc_id, verdict)
                # Hand B its share; once B has it, A's chunk goes on too.
                answer = ask_peer(peer, {"op": "verdict", "domain": domain, "id": mpc_id, "result": verdict["peer_result"],
                                         "removed": verdict["removed"], "checks": verdict["checks"]})
                if answer.get("ok"):
                    verdict["state"] = "done"
                    verdict.pop("peer_result", None)
                    self.spool.save_verdict(domain, mpc_id, verdict)
                    self.release(key, meta, verdict)
            except (OSError, ConnectionError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
                log.info("id=%s: will retry (%s)", mpc_id, e)
            except Exception as e:  # keep serving the other chunks
                log.warning("id=%s: unexpected error, will retry: %r", mpc_id, e)

    def serve(self):
        server = PeerServer((self.config.listen_host, self.config.listen_port), PeerHandler)
        server.daemon = self
        threading.Thread(target=server.serve_forever, daemon=True).start()
        log.info("mpc-check %s listening on %s:%d for %s", self.config.name, self.config.listen_host,
                 self.config.listen_port, ", ".join("%s (%s, peer %s)" % (d, p["role"], p["peer"])
                                                    for d, p in sorted(self.config.domains.items())))
        last_expiry = 0.0
        while not self.stop.is_set():
            self.step()
            if time.time() - last_expiry > 3600:
                self.spool.expire_verdicts()
                last_expiry = time.time()
            self.wake.wait(self.config.poll)
            self.wake.clear()
        server.shutdown()
        server.server_close()


# --- Commands -----------------------------------------------------------------------------------

def cmd_enqueue(config, args):
    data = sys.stdin.buffer.read()
    data = strip_header(data, HEADER)  # only the relays write this header
    mpc_id = get_header(data, "X-MPC-ID")
    recipients = list(args.recipients)
    domains = sorted({r.rsplit("@", 1)[-1].lower() for r in recipients if "@" in r} & set(config.domains))
    if not mpc_id or not domains:
        reinject(config, args.sender, recipients, data)
        return 0
    if len(domains) > 1:
        log.warning("id=%s: chunk for several checked domains %s; checking it for %s", mpc_id, domains, domains[0])
    key = Spool(config.spool).add({"id": mpc_id, "domain": domains[0], "sender": args.sender,
                                   "recipients": recipients, "arrived": time.time()}, data)
    log.info("id=%s domain=%s queued as %s", mpc_id, domains[0], key)
    return 0


def cmd_status(config, args):
    spool = Spool(config.spool)
    items = spool.items()
    print("%d chunk(s) waiting" % len(items))
    for key, meta in items:
        print("  %s  id=%s domain=%s waiting %.0fs" % (key, meta["id"], meta["domain"], time.time() - meta["arrived"]))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="MPC lab malware checks (phase 0 stub)")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    sub = parser.add_subparsers(dest="command", required=True)
    e = sub.add_parser("enqueue")
    e.add_argument("-f", dest="sender", default="")
    e.add_argument("recipients", nargs="+")
    sub.add_parser("serve")
    sub.add_parser("status")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="mpc-check: %(message)s", stream=sys.stderr)
    config = load_config(args.config)
    if args.command == "enqueue":
        try:
            return cmd_enqueue(config, args)
        except Exception as e:
            log.error("could not take the message: %s", e)
            return EX_TEMPFAIL  # Postfix keeps it and tries again
    if args.command == "status":
        return cmd_status(config, args)
    Daemon(config).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
