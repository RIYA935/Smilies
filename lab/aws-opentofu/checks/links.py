"""Malware checks, stage 9 (links, method B): the relay side (used by checks_mpc and mpc-check).

    step 1  smilies_links_find: where the links start (markers), opened to both relays
    step 2  smilies_links_tag: the tags of every candidate piece of each link (the host, its
            suffixes after a dot, the whole link), opened to relay B only, under relay A's key for
            this message; where a link or its host ends is not opened
    step 3  relay B looks the tags up among the tags relay A made of the list entries (sent with
            "start"), and puts the two bits it gets (a malware-list hit, a phishing-list hit)
            into the main job; there they become the message's block and warn bits

The plaintext reference (reference_tags, reference_bits) gives the same results as the MPC
programs and is what the tests compare them with. Standard library only.
"""
import base64
import email
import email.policy
import re
import secrets
import struct
import time

import links_params as L

BODY_FILE = re.compile(r"^smilies-body\.bin$", re.I)
SHARE_HEADER = 18
FIND = "smilies_links_find"
TAG = "smilies_links_tag"


class LinkError(Exception):
    pass


# --- The body share --------------------------------------------------------------------------

def body_share(data):
    """This relay's share bytes of the body in a chunk (format v2), or None if there is none."""
    msg = email.message_from_bytes(data, policy=email.policy.compat32)
    for part in msg.walk():
        if BODY_FILE.match(part.get_filename() or ""):
            payload = part.get_payload(decode=True) or b""
            if len(payload) < SHARE_HEADER or payload[:4] != b"SMLS" or payload[4] != 2 or payload[5] != 1 or payload[6] != 2:
                raise LinkError("the body share is not a v2 byte share")
            length = int.from_bytes(payload[10:18], "little")
            if len(payload) < SHARE_HEADER + length:
                raise LinkError("the body share is cut short")
            return payload[SHARE_HEADER:SHARE_HEADER + length]
    return None


def chunks(body_length):
    """The pieces step 1 searches: [(offset, bytes, program size)], covering the whole body;
    consecutive pieces overlap by OVERLAP bytes."""
    out, start = [], 0
    while True:
        n = min(L.CHUNK, body_length - start)
        out.append((start, n, L.bucket(max(n, 1), L.BODY_BUCKETS)))
        if start + n >= body_length:
            return out
        start += L.CHUNK - L.OVERLAP


# --- Step 1 ------------------------------------------------------------------------------------

def find_inputs(share, start, n, size):
    """The input line of either party for one piece of step 1."""
    buf = bytes(share[start:start + n]) + bytes(size - n)
    return " ".join(map(str, buf)) + "\n"


def parse_markers(text, offset=0, found=None):
    """{marker name: set of positions} from one piece's output, added to found."""
    found = {name: set() for name, _ in L.MARKERS} if found is None else found
    seen = set()
    for line in text.splitlines():
        m = re.match(r"marker (\w+) (.*)", line)
        if m and m.group(1) in found:
            bits = [int(x) for x in re.findall(r"\d+", m.group(2))]
            found[m.group(1)].update(offset + i for i, b in enumerate(bits) if b == 1)
            seen.add(m.group(1))
    if seen != set(found):
        raise LinkError("step 1 output has markers %s" % sorted(seen))
    return found


def links_from_markers(found):
    """[(start, host offset)] of the links, in order: every https:// and http://, and every www.
    that isn't just after one of them."""
    starts = {}
    for name in ("https", "http"):
        for pos in found.get(name, []):
            starts[pos] = L.HOST_OFFSET[name]
    for pos in found.get("www", []):
        if any(pos - s == starts[s] for s in starts if s < pos):
            continue
        starts.setdefault(pos, 0)
    return sorted(starts.items())


def batches(links):
    return [links[i:i + L.BATCH] for i in range(0, len(links), L.BATCH)]


# --- Step 2 ------------------------------------------------------------------------------------

def tag_inputs(party, share, links, keys=None):
    """The input file text of one party for step 2, and the program size (links, padded)."""
    size = L.bucket(max(len(links), 1), L.LINK_BUCKETS)
    windows = [bytes(share[s:s + L.WINDOW]).ljust(L.WINDOW, b"\0") for s, _ in links]
    windows += [bytes(L.WINDOW)] * (size - len(links))
    lines = []
    if party == 0:
        offsets = [h for _, h in links] + [0] * (size - len(links))
        lines.append(" ".join(map(str, offsets)))
        lines.append(" ".join(str(k) for k in keys))
    lines.append(" ".join(str(windows[k][j]) for j in range(L.WINDOW) for k in range(size)))
    return "\n".join(lines) + "\n", size


def parse_tags(text, size):
    """Relay B: the tags from step 2's output (SLOTS per link)."""
    for line in text.splitlines():
        if line.startswith("tags "):
            tags = [int(x) % L.P61 for x in re.findall(r"-?\d+", line[5:])]
            if len(tags) != L.SLOTS * size:
                raise LinkError("step 2 output has %d tags, not %d" % (len(tags), L.SLOTS * size))
            return tags
    raise LinkError("step 2 output has no tags")


def new_keys():
    return [secrets.randbelow(L.P61) for _ in range(L.KEYS)]


# --- The lists' side (relay A) ---------------------------------------------------------------

def list_tags(keys, fingerprints):
    """Relay A: the sorted tags of a list's fingerprints under this message's keys."""
    return sorted({L.prf(keys, f) for f in fingerprints})


def pack(values):
    return base64.b64encode(b"".join(struct.pack("<Q", v) for v in values)).decode()


def unpack(text):
    raw = base64.b64decode(text or "")
    if len(raw) % 8:
        raise LinkError("bad tag list")
    return [struct.unpack_from("<Q", raw, i)[0] for i in range(0, len(raw), 8)]


def hits(tags, malware_tags, phishing_tags):
    """Relay B: (malware hit, phishing hit) bits."""
    seen = set(tags)
    return int(not seen.isdisjoint(malware_tags)), int(not seen.isdisjoint(phishing_tags))


# --- Plaintext reference --------------------------------------------------------------------

def reference_links(body):
    """[(start, host offset)]: what step 1 reveals, from the plaintext."""
    text = body.lower()
    found = {}
    for name, marker in L.MARKERS:
        found[name] = [m.start() for m in re.finditer(b"(?=" + re.escape(marker) + b")", text)]
    return links_from_markers(found)


def first_of(window, chars, start=0):
    for j in range(start, len(window)):
        if window[j] in chars:
            return j
    return len(window)


def reference_candidates(window, h):
    """The valid candidate pieces (as bytes) of one link window: (link end, host end, pieces)."""
    window = bytes(window).ljust(L.WINDOW, b"\0")[:L.WINDOW]
    e = first_of(window, L.END_CHARS)
    t = first_of(window, L.END_CHARS + L.AFTER_DOMAIN, h)
    out = []
    for a in range(h, t):
        if a == h or window[a - 1] in L.BEFORE_DOMAIN:
            out.append(window[a:t])
    if e - h >= L.FULL_MIN:
        out.append(window[h:e])
    if e - h >= L.FULL_MIN + 1 and window[e - 1] in L.TRAILING:
        out.append(window[h:e - 1])
    if e - h >= L.FULL_MIN + 2 and window[e - 1] in L.TRAILING and window[e - 2] in L.TRAILING:
        out.append(window[h:e - 2])
    return e, t, out


def reference_tags(body, keys):
    """(links, sorted tags of the valid candidates) for a plaintext body."""
    links = reference_links(body)
    tags = set()
    for s, h in links:
        _, _, pieces = reference_candidates(body[s:s + L.WINDOW], h)
        tags.update(L.prf(keys, L.fingerprint(piece)) for piece in pieces)
    return links, sorted(tags)


def reference_bits(body, malware, phishing):
    """(block, warn) for a plaintext body; malware and phishing are sets of fingerprints."""
    links = reference_links(body)
    block = warn = 0
    for s, h in links:
        _, _, pieces = reference_candidates(body[s:s + L.WINDOW], h)
        fps = {L.fingerprint(piece) for piece in pieces}
        block |= int(not fps.isdisjoint(malware))
        warn |= int(not fps.isdisjoint(phishing))
    return block, warn


# --- Running stage 9 (one party) ---------------------------------------------------------------

def run_links(mpspdz, party, share, hosts, workdir, timeout, rundir=None, binary=None, keys=None, lists=None):
    """Runs stage 9 for one relay. share: this relay's body share bytes (the body's length is
    public). Relay A (party 0) gives keys; relay B (party 1) gives lists = (malware tags,
    phishing tags), the tags relay A made of the list entries under those keys.
    The whole body is searched, in pieces of CHUNK bytes, and the links are tagged in batches of
    BATCH; both relays run the same pieces and batches, since the body's length and the links'
    starts are known to both.
    Returns {"links": number found, "bits": (block, warn) for relay B (None for A), "runs":
    MP-SPDZ runs, "seconds"}."""
    import checks_mpc as cm
    started = time.time()
    deadline = started + timeout
    runs = 0

    def run(name, text):
        nonlocal runs
        left = deadline - time.time()
        if left <= 0:
            raise cm.JobError("the link check took longer than %.0fs" % timeout)
        runs += 1
        return cm.run_program(mpspdz, party, name, text, hosts, workdir, left, rundir, binary)

    found = None
    if share:
        for start, n, size in chunks(len(share)):
            name = cm.compile_any(mpspdz, FIND, [str(size)], ["links_params.py"])
            found = parse_markers(run(name, find_inputs(share, start, n, size)), start, found)
    found_links = links_from_markers(found or {})
    malware, phishing = (set(lists[0]), set(lists[1])) if party == 1 else (None, None)
    block = warn = 0
    for batch in batches(found_links):
        text, size = tag_inputs(party, share, batch, keys)
        name = cm.compile_any(mpspdz, TAG, [str(size)], ["links_params.py"])
        out = run(name, text)
        if party == 1:
            b, w = hits(parse_tags(out, size), malware, phishing)
            block, warn = block | b, warn | w
    return {"links": len(found_links), "bits": (block, warn) if party == 1 else None, "runs": runs,
            "seconds": round(time.time() - started, 1)}
