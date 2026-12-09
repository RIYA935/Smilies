#!/usr/bin/env python3
"""Runs the MPC checks with both parties on this machine and compares them with checks_ref.

    run_local.py MPSPDZ_DIR [--cases a,b,c] [--random K] [--binary PATH]

MPSPDZ_DIR is an MP-SPDZ release directory with Player-Data certificates for P0 and P1
(Scripts/setup-ssl.sh 2) and checks_policy.py + smilies_checks.mpc in Programs/Source. Each
attachment is split into two random byte shares, as the add-in does; the reconstructed warn bit
and the removed list must equal the reference's.
"""
import argparse
import os
import random
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks_mpc  # noqa: E402
import checks_ref  # noqa: E402
import make_corpus  # noqa: E402


def split(data, rng):
    a = bytes(rng.randrange(256) for _ in data)
    return a, bytes((x - y) % 256 for x, y in zip(data, a))


def random_attachment(rng):
    """A random file: a real magic number or none, a random known or unknown name, and
    sometimes a ZIP; used to compare the two implementations away from the hand-made cases."""
    kind = rng.choice(["zip", "magic", "plain", "office"])
    ext = rng.choice([e for e, _ in checks_ref.P.EXTENSIONS] + [".xyz", ".dat", "", ".PDF", ".Exe", ".tar.gz"])
    name = "file%d%s%s" % (rng.randrange(1000), ext, rng.choice(["", "", "", ".", " "]))
    if kind == "zip":
        names = [rng.choice(["a.txt", "b.exe", "c.JS", "d.json", "word/x.xml", "xl/y.xml", "vbaProject.bin",
                             "META-INF/MANIFEST.MF", "e.zip", "f.class", "g.onetoc2"]) for _ in range(rng.randrange(1, 6))]
        data = make_corpus.zip_bytes([(n + str(i) if n in names[:i] else n, "data") for i, n in enumerate(names)],
                                     comment=b"c" if rng.random() < 0.2 else b"", encrypt_first=rng.random() < 0.2)
    elif kind == "office":
        data = rng.choice([make_corpus.docx(), make_corpus.xlsx(), make_corpus.pptx(), make_corpus.jar(), make_corpus.odt()])
    elif kind == "magic":
        fam, sigs = rng.choice(checks_ref.P.OFFSET0)
        data = rng.choice(sigs) + bytes(rng.randrange(256) for _ in range(rng.randrange(0, 3000)))
        if rng.random() < 0.3:
            data = data[:rng.randrange(1, 40)]
    else:
        data = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 6000)))
        if rng.random() < 0.3:
            pos = rng.randrange(0, 1100)
            data = data[:pos] + b"%PDF" + data[pos:]
    return name, checks_ref.name_field(name) + data


def run(mpspdz, attachments, binary=None, strict=False, debug=False):
    rng = random.Random(7)
    a_side, b_side = [], []
    for number, att in enumerate(attachments, 1):
        x, y = split(att, rng)
        a_side.append((number, x))
        b_side.append((number, y))
    work = tempfile.mkdtemp(prefix="checks-")
    hosts = ["127.0.0.1:%d" % 14601, "127.0.0.1:%d" % 14602]
    results, errors = {}, []

    def party(p, shares):
        try:
            results[p] = checks_mpc.run_party(mpspdz, p, shares, hosts, os.path.join(work, "P%d" % p), 1800,
                                              strict, binary, ("debug",) if debug else ())
        except Exception as e:  # noqa: BLE001
            errors.append((p, e))

    checks_mpc.compile_program(mpspdz, len(attachments), extra=("debug",) if debug else ())
    threads = [threading.Thread(target=party, args=(p, s)) for p, s in ((1, b_side), (0, a_side))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise RuntimeError(errors)
    shares = [tuple(int(v) for v in results[p]["result"].split(",")) for p in (0, 1)]
    block = (shares[0][0] + shares[1][0]) % checks_mpc.PRIME
    warn = (shares[0][1] + shares[1][1]) % checks_mpc.PRIME
    assert results[0]["removed"] == results[1]["removed"]
    if debug:
        return results[0]["removed"], block, warn, results[0]["debug"]
    return results[0]["removed"], block, warn, results[0]["seconds"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mpspdz")
    ap.add_argument("--cases", default="")
    ap.add_argument("--random", type=int, default=0)
    ap.add_argument("--binary")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--debug", action="store_true", help="compare every intermediate bit, not only the results")
    args = ap.parse_args()
    corpus = make_corpus.corpus()
    if args.cases:
        wanted = args.cases.split(",")
        corpus = [c for c in corpus if c[0] in wanted]
    labels = [c[0] for c in corpus]
    atts = [c[1] for c in corpus]
    rng = random.Random(args.random)
    for i in range(args.random):
        name, att = random_attachment(rng)
        labels.append("random%d:%s" % (i, name))
        atts.append(att)
    removed, block, warn, secs = run(args.mpspdz, atts, args.binary, args.strict, args.debug)
    ref_removed, ref_warn, ref_bits = checks_ref.check_message(atts, args.strict)
    ok = removed == ref_removed and warn == ref_warn and block == 0
    if args.debug:
        compared = 0
        for key, values in secs:
            got = [int(v) for v in values.strip("[]").split(",")]
            want = [bits[key] for bits in ref_bits]
            compared += len(got)
            for i, (g, w) in enumerate(zip(got, want)):
                if g != w:
                    ok = False
                    print("  bit %s differs for %d %s: MPC %d, reference %d" % (key, i + 1, labels[i], g, w))
        print("compared %d intermediate bits" % compared)
        secs = 0
    print("attachments %d, MPC %.1fs" % (len(atts), secs))
    print("MPC removed %s warn %d block %d" % (removed, warn, block))
    print("ref removed %s warn %d" % (ref_removed, ref_warn))
    for i, label in enumerate(labels, 1):
        if (i in removed) != (i in ref_removed):
            print("  DIFFERENT:", i, label, checks_ref.reasons(ref_bits[i - 1]))
    for case, att, expected in corpus:
        got = "remove" if labels.index(case) + 1 in removed else None
        if expected == "remove" and not got:
            print("  expected remove:", case)
    print("MATCH" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
