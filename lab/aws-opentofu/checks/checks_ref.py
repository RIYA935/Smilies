#!/usr/bin/env python3
"""Malware checks, stages 2-4, on plaintext: the reference the MPC program must agree with.

It reads only the regions in checks_policy.regions and computes every bit the way
smilies_checks.mpc does (same sums, same products), so a difference between the two is a bug in
one of them. Usage, on plaintext attachments in the add-in's layout ([name field][file]):

    checks_ref.py FILE...            prints remove/warn per file and the reasons
    checks_ref.py --raw NAME FILE    the same for an ordinary file, giving its name

Standard library only.
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks_policy as P  # noqa: E402


def match_at(data, pos, pattern, caseless=False):
    pattern = P.pattern_bytes(pattern)
    if pos < 0 or pos + len(pattern) > len(data):
        return 0
    return int(all(P.byte_matches(data[pos + k], c, caseless) for k, c in enumerate(pattern)))


def scan(region, patterns, caseless=True):
    """Number of (window, pattern) hits over the whole region. The MPC scans the region with
    GAP zero bytes after it; no pattern contains a zero byte, so that changes nothing."""
    return sum(match_at(region, j, p, caseless) for p in patterns for j in range(len(region)))


def name_field(name):
    raw = name.encode("utf-8")[:P.NAME_FIELD - 2]
    return bytes(P.NAME_FIELD - 2 - len(raw)) + raw + len(raw).to_bytes(2, "little")


def check_regions(size, head, tail, fixed, strict_encrypted=False, listed=0):
    """All the bits for one attachment, as a dict; 'remove' and 'warn' are the results."""
    b = {}
    fx = lambda region, k: fixed[P.fixed_index(region, k)]  # noqa: E731
    head8 = bytes(fx("head", k) for k in range(8))
    name8 = bytes(fx("name", P.NAME_FIELD - P.NAME_TAIL - 2 + k) for k in range(P.NAME_TAIL))
    iso5 = bytes(fx("iso", k) for k in range(P.ISO_LEN))
    eocd = bytes(fx("eocd", k) for k in range(P.EOCD))

    # Stage 2
    for fam, sigs in P.OFFSET0:
        hit = sum(match_at(head8, 0, s) for s in sigs)
        if fam == "LNK" and size < P.LNK_MIN_SIZE:
            hit = 0
        b[fam] = hit
    off0 = sum(b[f] for f, _ in P.OFFSET0)
    pdf_any = int(scan(head, [P.PDF_MAGIC], caseless=False) > 0)
    b["PDF"] = pdf_any * (1 - off0)
    b["ISO"] = match_at(iso5, 0, P.ISO_MAGIC)
    count2 = off0 + b["PDF"]
    b["polyglot"] = count2 * b["ISO"]
    has_magic = count2 + b["ISO"] - b["polyglot"]
    b["NONE"] = 1 - has_magic
    b["exec"] = sum(b[f] for f in P.EXEC_FAMILIES)

    # Stage 3
    e = {ext: match_at(name8, P.NAME_TAIL - len(ext), ext, caseless=True) for ext, _ in P.EXTENSIONS}
    known = sum(e.values())
    b["blocked"] = sum(e[ext] for ext, fams in P.EXTENSIONS if fams is None)
    allowed = sum(e[ext] * sum(b[f] for f in fams) for ext, fams in P.EXTENSIONS if fams is not None)
    b["mismatch"] = sum(e[ext] for ext, fams in P.EXTENSIONS if fams is not None) - allowed
    b["trailing"] = sum(match_at(name8, P.NAME_TAIL - 1, t) for t in P.TRAILING)
    b["unknown_with_magic"] = (1 - known) * has_magic
    b["macro_ext"] = sum(e[x] for x in P.MACRO_EXTENSIONS)

    # Stage 4 (everything is multiplied by the ZIP bit at the end)
    eocd_end = match_at(eocd, 0, P.EOCD_MAGIC)
    dir_size = int.from_bytes(eocd[P.EOCD_SIZE_OFFSET:P.EOCD_SIZE_OFFSET + 4], "little")
    fits = int((dir_size >> 13) == 0) * int((dir_size & 0x1fff) <= P.DIR_FITS)
    cd_ok = eocd_end * fits
    b["zip_appended"] = eocd_end * (1 - b["ZIP"])
    hit = {cat: int(scan(tail, pats) > 0) for cat, pats in P.TAIL_PATTERNS.items()}
    first_enc = match_at(head8, 0, P.ZIP_LOCAL) * (head[P.LOCAL_FLAGS] & 1)
    cd_enc = sum(match_at(tail, t, P.CD_HEADER, caseless=False) * (tail[t + P.CD_FLAGS] & 1)
                 for t in range(P.TAIL - P.CD_FLAGS))
    encrypted = int(first_enc + cd_enc > 0)
    office_missing = sum((e[x] + e[y]) * cd_ok * (1 - hit[folder]) for folder, (x, y) in P.OFFICE.items())
    vba_bad = sum(e[x] for x in P.NO_MACRO_TYPES) * hit["vba"]
    vba_warn = hit["vba"] - vba_bad
    enc_nested = encrypted * hit["nested"]
    enc_remove = encrypted if strict_encrypted else enc_nested
    enc_warn = encrypted - enc_remove
    zip_remove = office_missing + vba_bad + hit["jar"] + hit["risky"] + enc_remove
    zip_warn = vba_warn + hit["nested"] + hit["ambiguous"] + enc_warn + (1 - cd_ok)
    b.update({"eocd_end": eocd_end, "cd_ok": cd_ok, "encrypted": encrypted, "office_missing": office_missing,
              "vba_bad": vba_bad, "vba_warn": vba_warn, "enc_remove": enc_remove, "enc_warn": enc_warn})
    b.update({"hit_" + k: v for k, v in hit.items()})

    # Stage 5: the attachment's SHA-256 is on the known-malware list (worked out in plaintext
    # by the caller; in MPC, from the relays' DPF sums).
    b["listed"] = int(bool(listed))
    remove_sum = (b["exec"] + b["polyglot"] + b["zip_appended"] + b["blocked"] + b["mismatch"] + b["trailing"]
                  + b["ZIP"] * zip_remove + b["listed"])
    warn_sum = (b["unknown_with_magic"] + b["macro_ext"] + sum(b[f] for f in P.WARN_FAMILIES)
                + b["ZIP"] * zip_warn)
    b["remove"] = int(remove_sum != 0)
    b["warn"] = int(warn_sum != 0)
    return b


def check_attachment(attachment, strict_encrypted=False, listed_hashes=()):
    """listed_hashes: SHA-256 and MD5 digests (bytes) of known malware, for stage 5."""
    content = attachment[P.NAME_FIELD:]
    listed = set(listed_hashes)
    hit = hashlib.sha256(content).digest() in listed or hashlib.md5(content).digest() in listed
    return check_regions(*P.regions(attachment), strict_encrypted=strict_encrypted, listed=hit)


def check_message(attachments, strict_encrypted=False, listed_hashes=()):
    """attachments: list of plaintext attachments ([name field][file]). Returns (remove list of
    1-based positions, message warn bit, per-attachment bits)."""
    results = [check_attachment(a, strict_encrypted, listed_hashes) for a in attachments]
    removed = [i + 1 for i, r in enumerate(results) if r["remove"]]
    warn = int(any(r["warn"] and not r["remove"] for r in results))
    return removed, warn, results


REASONS = ["listed", "exec", "polyglot", "zip_appended", "blocked", "mismatch", "trailing", "unknown_with_magic",
           "macro_ext", "office_missing", "vba_bad", "vba_warn", "enc_remove", "enc_warn"] + \
          ["hit_" + k for k in P.TAIL_PATTERNS] + list(P.WARN_FAMILIES)


def reasons(bits):
    out = [k for k in REASONS if bits.get(k)]
    if bits["ZIP"] and not bits["cd_ok"]:
        out.append("directory_not_read")
    return [k for k in out if bits["ZIP"] or not (k.startswith(("hit_", "office", "vba", "enc_")))]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--raw", nargs=2, metavar=("NAME", "FILE"), help="check an ordinary file under NAME")
    ap.add_argument("--strict-encrypted", action="store_true", help="remove every locked ZIP")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args(argv)
    items = []
    if args.raw:
        with open(args.raw[1], "rb") as f:
            items.append((args.raw[0], name_field(args.raw[0]) + f.read()))
    for path in args.files:
        with open(path, "rb") as f:
            items.append((path, f.read()))
    for label, data in items:
        bits = check_attachment(data, args.strict_encrypted)
        verdict = "remove" if bits["remove"] else "warn" if bits["warn"] else "pass"
        print(json.dumps({"file": label, "verdict": verdict, "reasons": reasons(bits)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
