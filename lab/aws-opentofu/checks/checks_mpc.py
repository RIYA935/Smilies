"""Malware checks, stages 2-5: the relay side of the MPC job (used by mpc-check, engine = mpc).

Each relay cuts the regions of checks_policy out of its own shares, evaluates its DPF key of
each attachment at the known-malware hashes of that attachment's size (stage 5, dpf.py and
hashlist.py), writes both as MP-SPDZ input, and runs smilies_checks.mpc with the other relay:
relay A (the domain's _mpc1 relay) is party 0, relay B is party 1. Both learn which attachments
to remove; each keeps its own shares mod p of the block and warn bits for its X-MPC-Malware
header. Stage 5 needs the "cryptography" package (for AES); the rest is standard library.
"""
import email
import email.policy
import fcntl
import os
import re
import secrets
import subprocess
import time

import checks_policy as P

PRIME = (1 << 61) - 1
CHECKS = "2,3,4"
CHECKS_WITH_HASHES = "2,3,4,5"
PROGRAM = "smilies_checks"
SHARE_MAGIC = b"SMLS"
SHARE_HEADER = 18
SHARE_VERSION = 2
KIND_ATTACHMENT = 2
RING_BYTES = 2
ATTACHMENT_FILE = re.compile(r"^smilies-att-(\d+)\.bin$", re.I)


class JobError(Exception):
    """The job can't run or failed; the chunk goes on as unchecked."""


# --- Shares in a chunk ------------------------------------------------------------------------

def attachment_shares(data):
    """[(number, share bytes)] of the attachment share files in a chunk, sorted by number.
    The share bytes are [name field][file], as checks_policy.regions expects."""
    return [(n, share) for n, share, _ in attachment_files(data)]


def attachment_files(data):
    """[(number, share bytes, DPF key area or None)] of the attachment share files in a chunk,
    sorted by number. The key area holds this relay's keys back to back (dpf.split_keys): for the
    file's SHA-256, then for its MD5."""
    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    found = {}
    for part in msg.walk():
        m = ATTACHMENT_FILE.match(part.get_filename() or "")
        if not m:
            continue
        payload = part.get_payload(decode=True) or b""
        number = int(m.group(1))
        if len(payload) < SHARE_HEADER or payload[:4] != SHARE_MAGIC:
            raise JobError("attachment %d: not a share file" % number)
        if payload[4] != SHARE_VERSION or payload[5] != KIND_ATTACHMENT or payload[6] != RING_BYTES:
            raise JobError("attachment %d: share format %d/%d/%d is not v2 bytes" % ((number,) + tuple(payload[4:7])))
        if int.from_bytes(payload[8:10], "little") != number:
            raise JobError("attachment %d: number in the share file differs" % number)
        length = int.from_bytes(payload[10:18], "little")
        share = payload[SHARE_HEADER:SHARE_HEADER + length]
        if len(share) != length or length < P.NAME_FIELD:
            raise JobError("attachment %d: share is %d bytes" % (number, len(share)))
        if number in found:
            raise JobError("attachment %d appears twice" % number)
        key = None
        at = SHARE_HEADER + length
        if len(payload) >= at + 4:
            key_length = int.from_bytes(payload[at:at + 4], "little")
            if key_length and len(payload) == at + 4 + key_length:
                key = payload[at + 4:]
        found[number] = (share, key)
    return [(n, share, key) for n, (share, key) in sorted(found.items())]


def summary(shares):
    """What the two relays compare before a job: attachment numbers and sizes (both public)."""
    return [[number, len(share)] for number, share in shares]


def hash_sums(files, hash_list):
    """Stage 5: this relay's share, mod p, of "attachment i is on the hash list", for each of
    files = [(number, share, key area)]: its SHA-256 key evaluated at every listed SHA-256 of the
    file's size (and of any size), plus its MD5 key at every listed MD5 of that size, added up.
    The two relays' sums add up to 1 (or 2, if both hashes are listed) for a listed file, 0 for
    one that isn't. A missing or unreadable key counts 0: the recipient's add-in refuses such a
    message anyway. hash_list None (the relays hold no common list) gives all zeros."""
    if hash_list is None:
        return [0] * len(files)
    import dpf
    evaluator = dpf.Dpf()
    sums = []
    for number, share, area in files:
        keys = {}
        try:
            for raw in dpf.split_keys(area or b""):
                k = dpf.DpfKey(raw)
                keys.setdefault(k.domain_bits, k)   # the first of each size
        except ValueError:
            pass
        sha256s, md5s = hash_list.candidates(len(share) - P.NAME_FIELD)
        total = 0
        for k, listed in ((keys.get(dpf.SHA256_BITS), sha256s), (keys.get(dpf.MD5_BITS), md5s)):
            if k is not None and listed:
                total += evaluator.sum_over(k, listed)
        sums.append(total % dpf.P)
    return sums


# --- Inputs and outputs -----------------------------------------------------------------------

def write_inputs(path, party, shares, strict_encrypted=False, masks=None, hash_sums_=None, link_bits=(0, 0)):
    """Writes the input file of one party (see the header of smilies_checks.mpc)."""
    regions = [P.regions(share) for _, share in shares]
    gap = bytes(P.GAP)
    head = b"".join(r[1] + gap for r in regions)
    tail = b"".join(r[2] + gap for r in regions)
    fixed = bytes(r[3][k] for k in range(len(P.FIXED)) for r in regions)  # position-major
    lines = []
    if party == 0:
        lines.append(" ".join("1" if r[0] >= P.LNK_MIN_SIZE else "0" for r in regions))
        lines.append("1" if strict_encrypted else "0")
    for buf in (head, tail, fixed):
        lines.append(" ".join(map(str, buf)))
    lines.append(" ".join(str(v % PRIME) for v in (hash_sums_ or [0] * len(shares))))
    if party == 1:
        lines.append("%d %d" % tuple(link_bits))
        lines.append("%d %d" % masks)
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def parse_output(text, n):
    """(remove bits, (block share, warn share) or None) from a party's output file."""
    removed = shares = None
    for line in text.splitlines():
        if line.startswith("policy "):
            if line.split()[1] != str(P.POLICY_VERSION):
                raise JobError("program has policy %s" % line.split()[1])
        elif line.startswith("remove "):
            removed = [int(x) for x in re.findall(r"\d+", line[len("remove "):])]
        elif line.startswith("shares "):
            shares = tuple(int(x) % PRIME for x in line.split()[1:3])
    if removed is None or len(removed) != n or any(b not in (0, 1) for b in removed):
        raise JobError("no remove line for %d attachments in the output" % n)
    return removed, shares


# --- Running MP-SPDZ --------------------------------------------------------------------------

def compile_program(mpspdz, n, timeout=600, extra=()):
    """Compiles smilies_checks for n attachments once and keeps it (Programs/Bytecode).
    extra: more program arguments ("debug" opens every intermediate bit; tests only)."""
    return compile_any(mpspdz, PROGRAM, [str(n)] + list(extra), ["checks_policy.py"], timeout)


def compile_any(mpspdz, program, args, deps=(), timeout=600):
    """Compiles Programs/Source/<program>.mpc with these arguments once and keeps it; again when
    the source or one of deps (other files in Programs/Source) is newer. Returns its name."""
    name = "-".join([program] + list(args))
    schedule = os.path.join(mpspdz, "Programs", "Schedules", name + ".sch")
    sources = [os.path.join(mpspdz, "Programs", "Source", f) for f in [program + ".mpc"] + list(deps)]
    newest = max(os.path.getmtime(f) for f in sources)
    with open(os.path.join(mpspdz, ".compile.lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.path.exists(schedule) and os.path.getmtime(schedule) >= newest:
            return name
        r = subprocess.run(["python3", "compile.py", "-F", "20", program] + list(args), cwd=mpspdz,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        if r.returncode != 0:
            raise JobError("compile failed: " + r.stdout.decode("utf-8", "replace")[-500:])
    return name


def run_program(mpspdz, party, name, input_text, hosts, workdir, timeout, rundir=None, binary=None):
    """Runs one party of a compiled program with this input; returns its output text. The input
    and output files hold shares and are deleted; the log stays in workdir."""
    os.makedirs(workdir, exist_ok=True)
    with open(os.path.join(workdir, "in-P%d-0" % party), "w") as f:
        f.write(input_text)
    with open(os.path.join(workdir, "hosts"), "w") as f:
        f.write("\n".join(hosts) + "\n")
    out = os.path.join(workdir, "out")
    try:
        os.unlink(out + "-P%d-0" % party)
    except FileNotFoundError:
        pass
    binary = binary or os.path.join(mpspdz, "semi-party.x")
    cmd = [binary, "-N", "2", "-p", str(party), "-P", str(PRIME), "-b", "10000",
           "-ip", os.path.join(workdir, "hosts"), "-IF", os.path.join(workdir, "in"), "-OF", out, name]
    try:
        r = subprocess.run(cmd, cwd=rundir or mpspdz, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise JobError("%s: party %d took longer than %.0fs" % (name, party, timeout))
    log = r.stdout.decode("utf-8", "replace")
    with open(os.path.join(workdir, name.split("-")[0] + ".log"), "w") as f:
        f.write(log)
    try:
        if r.returncode != 0:
            raise JobError("%s: party %d exited %d: %s" % (name, party, r.returncode, log.strip()[-300:]))
        try:
            with open(out + "-P%d-0" % party) as f:
                return f.read()
        except FileNotFoundError:
            raise JobError("%s: party %d wrote no output" % (name, party))
    finally:
        for leftover in ("in-P%d-0" % party, "out-P%d-0" % party):
            try:
                os.unlink(os.path.join(workdir, leftover))
            except FileNotFoundError:
                pass


def run_party(mpspdz, party, shares, hosts, workdir, timeout, strict_encrypted=False, binary=None, extra=(),
              rundir=None, hash_sums_=None, link_bits=None):
    """Runs one party of the job. hosts: ["host:port" of party 0, "host:port" of party 1].
    mpspdz: the MP-SPDZ directory (compiler and Programs). rundir: where the party runs, with
    Programs (or a link to it) and Player-Data holding this pair's TLS keys; default mpspdz.
    hash_sums_: this relay's stage 5 sums (hash_sums), or None to leave stage 5 out.
    link_bits: relay B's stage 9 bits (block, warn); None if stage 9 didn't run (then 0, 0).
    Returns {"removed": attachment numbers, "result": "<block share>,<warn share>", "checks"}."""
    n = len(shares)
    if n == 0:
        raise JobError("no attachments")
    os.makedirs(workdir, exist_ok=True)
    name = compile_program(mpspdz, n, extra=extra)
    masks = (secrets.randbelow(PRIME), secrets.randbelow(PRIME)) if party == 1 else None
    write_inputs(os.path.join(workdir, "in-P%d-0" % party), party, shares, strict_encrypted, masks, hash_sums_,
                 link_bits or (0, 0))
    with open(os.path.join(workdir, "hosts"), "w") as f:
        f.write("\n".join(hosts) + "\n")
    out = os.path.join(workdir, "out")
    try:
        os.unlink(out + "-P%d-0" % party)
    except FileNotFoundError:
        pass
    binary = binary or os.path.join(mpspdz, "semi-party.x")
    # -b 10000: bigger preprocessing batches; ten times fewer rounds than the default.
    cmd = [binary, "-N", "2", "-p", str(party), "-P", str(PRIME), "-b", "10000",
           "-ip", os.path.join(workdir, "hosts"), "-IF", os.path.join(workdir, "in"), "-OF", out, name]
    started = time.time()
    try:
        r = subprocess.run(cmd, cwd=rundir or mpspdz, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise JobError("party %d took longer than %.0fs" % (party, timeout))
    log = r.stdout.decode("utf-8", "replace")
    with open(os.path.join(workdir, "party.log"), "w") as f:
        f.write(log)
    if r.returncode != 0:
        raise JobError("party %d exited %d: %s" % (party, r.returncode, log.strip()[-300:]))
    try:
        with open(out + "-P%d-0" % party) as f:
            text = f.read()
    except FileNotFoundError:
        raise JobError("party %d wrote no output" % party)
    finally:
        for leftover in ("in-P%d-0" % party, "out-P%d-0" % party):
            try:
                os.unlink(os.path.join(workdir, leftover))   # they hold shares; the log stays
            except FileNotFoundError:
                pass
    removed_bits, shares_out = parse_output(text, n)
    if party == 0 and shares_out is None:
        raise JobError("party 0 got no shares")
    mine = shares_out if party == 0 else masks
    result = {"removed": [number for (number, _), bit in zip(shares, removed_bits) if bit],
              "result": "%d,%d" % mine, "checks": CHECKS if hash_sums_ is None else CHECKS_WITH_HASHES,
              "seconds": round(time.time() - started, 1)}
    if extra:
        result["debug"] = [line.split(" ", 2)[1:] for line in text.splitlines() if line.startswith("debug ")]
    return result
