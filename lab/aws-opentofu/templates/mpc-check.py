#!/usr/bin/env python3
"""MPC lab: malware checks at the recipient's MPC relays (stages 2-5 and 9 in MPC, or a test stub).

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

  X-MPC-Malware: relay.provider-a.test; v=1; id=<X-MPC-ID>; checks=2,3,4,5,9; policy=3; links=4;
                 removed=2; result=<b>,<w>

result holds this relay's shares mod p = 2^61 - 1 of two bits, block and warn; the Outlook
add-in adds the shares of all chunks, so neither relay learns the verdict. removed lists the
attachments both relays took out (the only thing the job opens). outside=N (only when N > 0)
counts parts the relay took out because they weren't share files: files the sender's mail
program put in the chunk in the clear, which would bypass the shares and the checks. links=N
(when stage 9 ran) is the number of links found in the (whole) body: the relays learn where they
start.

Two engines (engine in the configuration):
  mpc   stages 2-4 (file type, extension, inside ZIP and Office files), 5 (known-malware hashes)
        and 9 (links in the body), run by both relays in MP-SPDZ on their shares (checks_mpc.py,
        links.py and the .mpc programs). A sends B "start" (with, for stage 9, the tags of its
        link lists under a new key), both run their party, then A asks B to "confirm" they agree
        on the removed list. For a message without attachments, B makes the result shares from
        its stage 9 bits and hands A its share with the confirmation.
  stub  shares of a fixed verdict (stub_verdict: pass, warn, block, unchecked or remove:N), to
        test the add-in's actions.

Standard library only. Configuration: /etc/mpc-check.conf (see load_config).
"""
import argparse
import base64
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
import shutil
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
        self.engine = "stub"
        self.address = ""                     # this relay's address, for the MPC connection
        self.mpc_port = 2601
        self.mpspdz = "/opt/mp-spdz"           # MP-SPDZ: compiler, Programs, semi-party.x
        self.checks_lib = "/usr/local/lib/mpc-check"
        self.work = "/var/lib/mpc-check"      # <domain>/ (Player-Data, Programs) and jobs/
        self.encrypted_zip = "warn"
        self.hashlists = "/var/lib/mpc-check/hashes"   # stage 5 indexes (hashlist.py); "off" = no stage 5
        self.linklists = "/var/lib/mpc-check/links"    # stage 9 indexes (linklist.py); "off" = no stage 9
        self.domains = {}  # domain -> {"peer", "peer_address", "peer_port", "role"}


def load_config(path):
    """INI file:

    [mpc-check]
    name = relay.provider-a.test        ; this relay, as named in X-MPC-Via
    listen = 0.0.0.0:2600               ; for the peer relays
    spool = /var/spool/mpc-check
    partner_wait_seconds = 600
    job_limit_seconds = 300
    engine = mpc                        ; mpc | stub
    stub_verdict = pass                 ; stub only: pass | warn | block | unchecked | remove:N
    address = 10.20.1.10                ; mpc: this relay's address for the MPC connection
    mpc_port = 2601                     ; mpc: MP-SPDZ port (the same on both relays)
    encrypted_zip = warn                ; mpc: warn | remove (locked ZIPs; both relays alike)
    hashlists = /var/lib/mpc-check/hashes ; mpc: known-malware lists (stage 5), or off
    linklists = /var/lib/mpc-check/links  ; mpc: malicious link lists (stage 9, used by relay A), or off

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
    c.engine = s.get("engine", c.engine).strip().lower()
    if c.engine not in ("mpc", "stub"):
        raise SystemExit("mpc-check: engine must be mpc or stub")
    c.address = s.get("address", c.address).strip()
    c.mpc_port = int(s.get("mpc_port", c.mpc_port))
    c.mpspdz = s.get("mpspdz", c.mpspdz)
    c.checks_lib = s.get("checks_lib", c.checks_lib)
    c.work = s.get("work", c.work)
    c.encrypted_zip = s.get("encrypted_zip", c.encrypted_zip).strip().lower()
    if c.encrypted_zip not in ("warn", "remove"):
        raise SystemExit("mpc-check: encrypted_zip must be warn or remove")
    c.hashlists = s.get("hashlists", c.hashlists).strip()
    c.linklists = s.get("linklists", c.linklists).strip()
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
            "peer_mpc_port": int(d.get("peer_mpc_port", str(c.mpc_port))),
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


NAME_FIELD = 256          # the attachment's name field at the start of its share


def name_only(payload):
    """A v2 share file cut down to its name field: the same header with length 256, the first
    256 share bytes and no DPF key. The add-in rebuilds the removed attachment's name from these
    to name it in its banner; the file itself is gone. None if the share isn't v2."""
    if len(payload) < 18 + NAME_FIELD or payload[:4] != b"SMLS" or payload[4] != 2 or payload[6] != 2:
        return None
    if int.from_bytes(payload[10:18], "little") < NAME_FIELD:
        return None
    return payload[:10] + NAME_FIELD.to_bytes(8, "little") + payload[18:18 + NAME_FIELD] + bytes(4)


def remove_attachments(data, numbers):
    """Removes the given attachments (smilies-att-N.bin) from the chunk: each share file is
    replaced by its name-only share (see name_only), or dropped if it can't be cut down.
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
                short = name_only(sub.get_payload(decode=True) or b"")
                if short is None:
                    continue
                sub.set_payload(base64.encodebytes(short).decode("ascii"))
                del sub["Content-Transfer-Encoding"]
                sub["Content-Transfer-Encoding"] = "base64"
            else:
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


SHARE_FILE = re.compile(r"^smilies-(body|att-\d+)\.bin$", re.I)


def strip_outside(data):
    """Takes out of a chunk every part that isn't a share file or the placeholder text: files
    sent in the clear next to the shares (a broken or hostile sender), which would bypass the
    shares and the malware checks. Returns (new data, how many parts were taken out)."""
    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    if not msg.is_multipart():
        return data, 0
    taken = [0]

    def keep(part):
        if part.is_multipart():
            return True
        name = part.get_filename()
        if name:
            return bool(SHARE_FILE.match(name))
        disposition = (part.get("Content-Disposition") or "").split(";")[0].strip().lower()
        return part.get_content_maintype() == "text" and disposition != "attachment"

    def prune(part):
        payload = part.get_payload()
        kept = []
        for sub in payload:
            if not keep(sub):
                taken[0] += 1
                continue
            if sub.is_multipart():
                prune(sub)
            kept.append(sub)
        part.set_payload(kept)

    prune(msg)
    if not taken[0]:
        return data, 0
    out = io.BytesIO()
    email.generator.BytesGenerator(out, mangle_from_=False, policy=email.policy.compat32.clone(max_line_length=0)).flatten(msg)
    return out.getvalue(), taken[0]


def header_value(config, mpc_id, result, removed, checks, policy=None, outside=0, links=None):
    return "%s; v=1; id=%s; checks=%s;%s%s removed=%s;%s result=%s" % (
        config.name, mpc_id, checks or "none", " policy=%s;" % policy if policy else "",
        " links=%d;" % links if links is not None else "",
        ",".join(str(n) for n in removed), " outside=%d;" % outside if outside else "", result)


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


# --- The MPC job --------------------------------------------------------------------------------

UNCHECKED = {"result": "unchecked", "removed": [], "checks": ""}


def zero_shares():
    """Fresh shares of block = warn = 0: (A's result, B's result)."""
    r_block, r_warn = secrets.randbelow(P), secrets.randbelow(P)
    return "%d,%d" % (r_block, r_warn), "%d,%d" % ((-r_block) % P, (-r_warn) % P)


def stub_job(config):
    """Shares of a fixed verdict: (result for A, result for B, removed, checks).

    For tests of the add-in. The relays never see the verdict bits with the mpc engine; here A
    picks them from the configuration, which is fine for a stub that checks nothing."""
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


_checks = None


def checks(config):
    """checks_mpc, the MPC side of stages 2-5 (installed next to checks_policy.py, dpf.py and
    hashlist.py)."""
    global _checks
    if _checks is None:
        sys.path.insert(0, config.checks_lib)
        import checks_mpc
        _checks = checks_mpc
    return _checks


def chunk_total(data):
    """m from X-MPC-Chunk "[n/m]", or None."""
    m = re.search(r"(\d+)\s*/\s*(\d+)", get_header(data, "X-MPC-Chunk") or "")
    return int(m.group(2)) if m else None


def mpc_hosts(config, peer):
    """MP-SPDZ addresses of party 0 (role A) and party 1 (role B)."""
    me = "%s:%d" % (config.address, config.mpc_port)
    other = "%s:%d" % (peer["peer_address"], peer.get("peer_mpc_port", config.mpc_port))
    return [me, other] if peer["role"] == "A" else [other, me]


def hash_lists(config):
    """Ids of this relay's known-malware lists, newest first ([] with hashlists = off)."""
    if config.hashlists.lower() in ("", "off", "none"):
        return []
    checks(config)        # puts checks_lib on the path
    import hashlist
    return hashlist.available(config.hashlists)


def common_list(theirs, mine):
    """The newest list both relays hold (the first of A's that B has), or None."""
    return next((i for i in theirs if i in set(mine)), None)


def stage5_sums(config, files, list_id, mpc_id):
    """This relay's DPF sums for the job, or None to leave stage 5 out (no common list)."""
    if list_id is None:
        return None
    cm = checks(config)
    import hashlist
    started = time.time()
    with hashlist.HashList(list_id, config.hashlists) as hl:
        sums = cm.hash_sums(files, hl)
    log.info("id=%s: hash list %s (%d entries) looked up in %.1fs", mpc_id, list_id, len(hl), time.time() - started)
    return sums


def run_mpc(config, domain, mpc_id, peer, job, list_id=None, link=None):
    """Runs this relay's party of the job. job = (files, body): files = [(number, share, key)],
    body = this relay's body share (or None); list_id: the hash list both relays use for stage 5
    (None: without stage 5); link: for stage 9, A's keys (role A) or (malware tags, phishing
    tags) (role B); None: without stage 9.
    Returns {"result", "removed", "checks", "policy", "links"}; for a message without
    attachments, role B's also has "peer_share" (A's result share) and role A's result is
    "pending" until B's confirmation brings it."""
    cm = checks(config)
    files, body = job
    workdir = os.path.join(config.work, "jobs", safe_id(mpc_id))
    party = 0 if peer["role"] == "A" else 1
    hosts = mpc_hosts(config, peer)
    rundir = os.path.join(config.work, domain)
    done = {"removed": [], "policy": cm.P.POLICY_VERSION, "links": None}
    checks_done = []
    link_bits = None
    try:
        if link is not None and body is not None:
            import links as lk
            out = lk.run_links(config.mpspdz, party, body, hosts, os.path.join(workdir, "links"), config.job_limit,
                               rundir, keys=link if party == 0 else None, lists=link if party == 1 else None)
            link_bits = out["bits"]
            done["links"] = out["links"]
            log.info("id=%s: links: %d found, checked in %ss (%d MP-SPDZ runs)", mpc_id, out["links"],
                     out["seconds"], out["runs"])
        if files:
            sums = stage5_sums(config, files, list_id, mpc_id)
            shares = [(n, share) for n, share, _ in files]
            out = cm.run_party(config.mpspdz, party, shares, hosts, workdir, config.job_limit,
                               strict_encrypted=config.encrypted_zip == "remove", rundir=rundir,
                               hash_sums_=sums, link_bits=link_bits)
            log.info("id=%s: MPC party %d done in %ss, removed %s", mpc_id, party, out["seconds"], out["removed"] or "none")
            done.update(result=out["result"], removed=out["removed"])
            checks_done.append(out["checks"])
        elif party == 1:
            r_block, r_warn = secrets.randbelow(P), secrets.randbelow(P)
            b, w = link_bits or (0, 0)
            done.update(result="%d,%d" % (r_block, r_warn), peer_share="%d,%d" % ((b - r_block) % P, (w - r_warn) % P))
        else:
            done["result"] = "pending"
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    if done["links"] is not None:
        checks_done.append("9")
    done["checks"] = ",".join(checks_done)
    return done


def job_request(config, data):
    """What A sends B with "start", from A's chunk: (request fields, (files, body)), files =
    [(number, share, key)], body = the body share or None."""
    cm = checks(config)
    if chunk_total(data) != 2:
        raise cm.JobError("the message was split into %s shares, the MPC job needs 2" % chunk_total(data))
    files = cm.attachment_files(data)
    import links as lk
    try:
        body = lk.body_share(data)
    except lk.LinkError as e:
        raise cm.JobError(str(e))
    return {"summary": cm.summary([(n, share) for n, share, _ in files]), "policy": cm.P.POLICY_VERSION,
            "encrypted_zip": config.encrypted_zip, "body": None if body is None else len(body)}, (files, body)


def link_request(config, mpc_id):
    """Role A, stage 9: (keys, request fields) with the tags of this relay's link lists under
    new keys, or (None, None) without stage 9 (no lists here, or linklists = off)."""
    if config.linklists.lower() in ("", "off", "none"):
        return None, None
    checks(config)
    import linklist
    import links as lk
    loaded = linklist.load(config.linklists)
    if loaded is None:
        log.info("id=%s: no link lists yet; stage 9 left out", mpc_id)
        return None, None
    list_id, lists = loaded
    keys = lk.new_keys()
    started = time.time()
    fields = {"list": list_id, "malware": lk.pack(lk.list_tags(keys, lists["malware"])),
              "phishing": lk.pack(lk.list_tags(keys, lists["phishing"]))}
    log.info("id=%s: link list %s (%d malware, %d phishing) tagged in %.1fs", mpc_id, list_id,
             len(lists["malware"]), len(lists["phishing"]), time.time() - started)
    return keys, fields


# --- Peer protocol: one JSON line each way per connection ----------------------------------------

MAX_REQUEST = 64 << 20      # a "start" carries relay A's list tags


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
            request = json.loads(self.rfile.readline(MAX_REQUEST) or b"{}")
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
            elif op == "start":
                self.reply(daemon.start_b(domain, mpc_id, peer, request))
            elif op == "confirm":
                self.reply(daemon.confirm_b(domain, mpc_id, request))
            elif op == "verdict":
                verdict = {"result": str(request["result"]), "removed": [int(n) for n in request.get("removed", [])],
                           "checks": str(request.get("checks", "")), "at": time.time()}
                if isinstance(request.get("policy"), int):
                    verdict["policy"] = request["policy"]
                if not re.fullmatch(r"none|[\d,]*", verdict["checks"]):
                    self.reply({"error": "bad checks"})
                    return
                if not re.fullmatch(r"unchecked|pass|warn|block|\d+,\d+", verdict["result"]):
                    self.reply({"error": "bad result"})
                    return
                with daemon.lock:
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
        self.lock = threading.Lock()      # verdict files written by B's job thread and handlers
        self.busy = False                 # B runs one MPC job at a time

    def release(self, key, meta, verdict):
        data, outside = strip_outside(self.spool.data(key))
        if outside:
            log.warning("id=%s: took out %d part(s) that weren't share files (sent in the clear)", meta["id"], outside)
        removed = verdict.get("removed", [])
        if removed:
            data, found = remove_attachments(data, removed)
            missing = sorted(set(removed) - set(found))
            if missing:
                log.warning("id=%s: attachment(s) %s to remove were not in the chunk", meta["id"], missing)
        value = header_value(self.config, meta["id"], verdict["result"], removed, verdict.get("checks", ""),
                             verdict.get("policy"), outside, verdict.get("links"))
        data = add_header(data, HEADER, value)
        reinject(self.config, meta["sender"], meta["recipients"], data)
        self.spool.remove(key)
        log.info("id=%s domain=%s passed on after %.1fs: %s", meta["id"], meta["domain"], time.time() - meta["arrived"], value)

    # --- role B ---

    def start_b(self, domain, mpc_id, peer, request):
        """A asks B to run its party. Checks both relays hold the same attachments under the
        same policy, then runs the job in a thread; A asks for the outcome with "confirm", and
        only then does B's chunk go on (states: running, ran, done)."""
        if self.config.engine != "mpc":
            return {"error": "engine is " + self.config.engine}
        with self.lock:
            current = self.spool.verdict(domain, mpc_id)
            if current is not None:
                return {"ok": True} if current.get("state") == "running" else {"error": "this chunk is already done"}
            if self.busy:
                return {"busy": True}
            item = next(((k, m) for k, m in self.spool.items() if m["domain"] == domain and m["id"] == mpc_id), None)
            if item is None:
                return {"error": "no such chunk"}
            try:
                mine, shares = job_request(self.config, self.spool.data(item[0]))
            except Exception as e:
                return {"error": str(e)}
            for field in ("summary", "policy", "encrypted_zip", "body"):
                if request.get(field) != mine[field]:
                    return {"error": "%s differs: %r here, %r there" % (field, mine[field], request.get(field))}
            link = None
            if request.get("links") is not None:
                if mine["body"] is None:
                    return {"error": "no body share here for the link check"}
                try:
                    import links as lk
                    link = (lk.unpack(request["links"]["malware"]), lk.unpack(request["links"]["phishing"]))
                except Exception as e:
                    return {"error": "bad link tags: %s" % e}
            if not shares[0] and link is None:
                return {"error": "nothing to run"}
            try:
                list_id = common_list([str(i) for i in request.get("hashlists") or []], hash_lists(self.config))
            except Exception as e:
                log.warning("id=%s: can't read the hash lists, stage 5 left out: %s", mpc_id, e)
                list_id = None
            self.spool.save_verdict(domain, mpc_id, {"state": "running", "at": time.time()})
            self.busy = True
        threading.Thread(target=self.run_b, args=(domain, mpc_id, peer, shares, list_id, link), daemon=True).start()
        return {"ok": True, "hashlist": list_id}

    def run_b(self, domain, mpc_id, peer, shares, list_id=None, link=None):
        try:
            verdict = run_mpc(self.config, domain, mpc_id, peer, shares, list_id, link)
        except Exception as e:
            log.warning("id=%s: MPC job failed: %s", mpc_id, e)
            verdict = dict(UNCHECKED)
        verdict.update(state="ran", at=time.time())   # B's chunk goes on once A confirms
        with self.lock:
            current = self.spool.verdict(domain, mpc_id)
            if current is not None and current.get("state") == "running":  # A may have given up already
                self.spool.save_verdict(domain, mpc_id, verdict)
            self.busy = False
        self.wake.set()

    def confirm_b(self, domain, mpc_id, request):
        """A ran its party and asks whether B got the same; if so both chunks go on."""
        with self.lock:
            v = self.spool.verdict(domain, mpc_id)
            if v is None or v.get("state") == "running":
                return {"wait": True}
            if v.get("state") == "done":
                return {"ok": True} if v["result"] != "unchecked" else {"failed": "already passed on unchecked"}
            if v["result"] == "unchecked":
                answer = {"failed": "the job failed here"}
            elif sorted(v.get("removed", [])) != sorted(int(n) for n in request.get("removed", [])):
                answer = {"failed": "removed lists differ: %s here" % v.get("removed")}
            else:
                v["state"] = "done"
                share = v.pop("peer_share", None)
                self.spool.save_verdict(domain, mpc_id, v)
                self.wake.set()
                return {"ok": True, "result": share} if share else {"ok": True}
            # A will send "unchecked" next; until then, keep this chunk.
            return answer

    # --- role A ---

    def start_a(self, key, meta, peer):
        """A's side of a new job: a verdict in state "sending" (B gets peer_result with
        "verdict") or "confirm" (both ran their party), or None to try again later."""
        domain, mpc_id = meta["domain"], meta["id"]
        if self.config.engine == "stub":
            mine, theirs, removed, checks_done = stub_job(self.config)
            return {"result": mine, "removed": removed, "checks": checks_done, "state": "sending", "peer_result": theirs}
        try:
            request, shares = job_request(self.config, self.spool.data(key))
            try:
                request["hashlists"] = hash_lists(self.config)
            except Exception as e:
                log.warning("id=%s: can't read the hash lists, stage 5 left out: %s", mpc_id, e)
                request["hashlists"] = []
            keys = None
            if shares[1] is not None:
                keys, request["links"] = link_request(self.config, mpc_id)
            if not shares[0] and keys is None:
                mine, theirs = zero_shares()
                return {"result": mine, "removed": [], "checks": checks(self.config).CHECKS, "state": "sending",
                        "peer_result": theirs, "policy": request["policy"]}
            try:
                answer = ask_peer(peer, dict(request, op="start", domain=domain, id=mpc_id), timeout=60.0)
            except OSError as e:
                log.info("id=%s: will retry starting the job (%s)", mpc_id, e)
                return None
            if answer.get("busy"):
                return None
            if not answer.get("ok"):
                raise checks(self.config).JobError("the peer refused: %s" % answer.get("error"))
            list_id = answer.get("hashlist")
            if list_id is not None and list_id not in request["hashlists"]:
                raise checks(self.config).JobError("the peer picked hash list %r, which isn't here" % list_id)
            if list_id is None and request["hashlists"]:
                log.info("id=%s: no hash list in common with the peer; stage 5 left out", mpc_id)
            verdict = run_mpc(self.config, domain, mpc_id, peer, shares, list_id, keys)
            verdict["state"] = "confirm"
            return verdict
        except Exception as e:
            log.warning("id=%s: MPC job failed, passing it on unchecked: %s", mpc_id, e)
            return dict(UNCHECKED, state="sending", peer_result="unchecked")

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
                    self.release(key, meta, UNCHECKED)
                    continue
                if peer["role"] != "A":
                    continue  # B waits for A
                if verdict is None:
                    if not ask_peer(peer, {"op": "have", "domain": domain, "id": mpc_id}).get("have"):
                        continue
                    started = time.time()
                    verdict = self.start_a(key, meta, peer)
                    if verdict is None:
                        continue
                    if time.time() - started > self.config.job_limit:
                        verdict = dict(UNCHECKED, state="sending", peer_result="unchecked")
                    verdict["at"] = now
                    self.spool.save_verdict(domain, mpc_id, verdict)
                if verdict.get("state") == "confirm":
                    answer = ask_peer(peer, {"op": "confirm", "domain": domain, "id": mpc_id,
                                             "removed": verdict["removed"]})
                    if answer.get("wait"):
                        continue
                    if answer.get("ok") and verdict.get("result") == "pending":
                        share = str(answer.get("result") or "")
                        if not re.fullmatch(r"\d+,\d+", share):
                            answer = {"failed": "no result share for a message without attachments"}
                        else:
                            verdict["result"] = share
                    if answer.get("ok"):
                        verdict["state"] = "done"
                        self.spool.save_verdict(domain, mpc_id, verdict)
                        self.release(key, meta, verdict)
                        continue
                    log.warning("id=%s: the peer's job disagrees (%s); passing it on unchecked", mpc_id, answer.get("failed"))
                    verdict = dict(UNCHECKED, state="sending", peer_result="unchecked", at=now)
                    self.spool.save_verdict(domain, mpc_id, verdict)
                # Hand B its share; once B has it, A's chunk goes on too.
                answer = ask_peer(peer, {"op": "verdict", "domain": domain, "id": mpc_id, "result": verdict["peer_result"],
                                         "removed": verdict["removed"], "checks": verdict["checks"],
                                         "policy": verdict.get("policy")})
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
    parser = argparse.ArgumentParser(description="MPC lab malware checks (stages 2-4)")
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
