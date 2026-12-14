"""Tests for the stage 2-4 rules (checks/): the reference checker on the test files, the policy
tables, and the relay-side helpers that don't need MP-SPDZ.

Run from lab/aws-opentofu:  python3 -m unittest discover -s tests -v
The MPC program itself is compared with the reference by checks/run_local.py (needs MP-SPDZ) and
by test_mpc_engine.py when MPSPDZ_DIR is set.
"""
import base64
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "checks"))
import checks_mpc  # noqa: E402
import checks_policy as P  # noqa: E402
import checks_ref  # noqa: E402
import make_corpus  # noqa: E402


def share_file(number, share, kind=2, key=b""):
    return (b"SMLS" + bytes([2, kind, 2, 0]) + number.to_bytes(2, "little") + len(share).to_bytes(8, "little")
            + share + len(key).to_bytes(4, "little") + key)


def chunk_with(files, index=1, total=2):
    """A chunk (email) holding the given share files: [(file name, bytes)]."""
    parts = [b"--B\nContent-Type: text/plain\n\nshare\n"]
    for name, data in files:
        parts.append(b"--B\nContent-Type: application/octet-stream; name=\"" + name.encode() + b"\"\n"
                     b"Content-Disposition: attachment; filename=\"" + name.encode() + b"\"\n"
                     b"Content-Transfer-Encoding: base64\n\n" + base64.encodebytes(data))
    return (b"X-MPC-ID: X\nX-MPC-Chunk: [%03d/%03d]\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; boundary=\"B\"\n\n" % (index, total) + b"".join(parts) + b"--B--\n")


class Reference(unittest.TestCase):
    def test_corpus_verdicts(self):
        for case, att, expected in make_corpus.corpus():
            bits = checks_ref.check_attachment(att)
            got = "remove" if bits["remove"] else "warn" if bits["warn"] else "pass"
            self.assertEqual(got, expected, "%s: %s" % (case, checks_ref.reasons(bits)))

    def test_strict_policy_removes_every_locked_zip(self):
        att = dict((c, a) for c, a, _ in make_corpus.corpus())["locked_zip_pdf"]
        self.assertEqual(checks_ref.check_attachment(att)["remove"], 0)
        self.assertEqual(checks_ref.check_attachment(att, strict_encrypted=True)["remove"], 1)

    def test_message_warn_ignores_removed_attachments(self):
        c = dict((c, a) for c, a, _ in make_corpus.corpus())
        self.assertEqual(checks_ref.check_message([c["pdf"], c["exe_as_pdf"]])[:2], ([2], 0))
        self.assertEqual(checks_ref.check_message([c["doc"], c["exe_as_pdf"]])[:2], ([2], 1))

    def test_case_folding_only_touches_letters(self):
        self.assertTrue(P.byte_matches(ord("E"), ord("e"), True))
        self.assertFalse(P.byte_matches(ord("E"), ord("e"), False))
        self.assertFalse(P.byte_matches(0x0e, ord("."), True), "'.' is not a letter: bit 5 counts")
        self.assertFalse(P.byte_matches(ord("%"), ord("e"), True))


class Policy(unittest.TestCase):
    def test_offset0_signatures_exclude_each_other(self):
        sigs = [s for _, ss in P.OFFSET0 for s in ss]
        for a in sigs:
            for b in sigs:
                if a is not b:
                    self.assertFalse(b.startswith(a), "%r is a prefix of %r: both could match" % (a, b))

    def test_extensions_are_one_hot(self):
        exts = [e for e, _ in P.EXTENSIONS]
        self.assertEqual(len(exts), len(set(exts)))
        for e in exts:
            self.assertTrue(e.startswith(".") and "." not in e[1:] and len(e) <= P.NAME_TAIL, e)

    def test_no_pattern_contains_a_zero_byte_or_outgrows_the_gap(self):
        # The MPC pads and separates attachments with zero bytes; this keeps windows apart.
        pats = [P.PDF_MAGIC, P.ISO_MAGIC, P.CD_HEADER, P.EOCD_MAGIC] + \
               [P.pattern_bytes(p) for ps in P.TAIL_PATTERNS.values() for p in ps] + \
               [P.pattern_bytes(e) for e, _ in P.EXTENSIONS]
        for p in pats:
            self.assertNotIn(0, p, p)
            self.assertLess(len(p), P.GAP, p)

    def test_regions_of_a_small_file(self):
        att = checks_ref.name_field("a.pdf") + b"%PDF-1"
        size, head, tail, fixed = P.regions(att)
        self.assertEqual(size, 6)
        self.assertEqual(head[:6], b"%PDF-1")
        self.assertEqual(tail[-6:], b"%PDF-1")
        self.assertEqual(tail[:-6], bytes(P.TAIL - 6))
        name = bytes(fixed[P.fixed_index("name", k)] for k in range(246, 254))
        self.assertEqual(name, b"\0\0\0a.pdf")


class RelayHelpers(unittest.TestCase):
    def test_attachment_shares_reads_v2_files(self):
        data = chunk_with([("smilies-body.bin", share_file(0, b"body", kind=1)),
                           ("smilies-att-2.bin", share_file(2, bytes(300))),
                           ("smilies-att-1.bin", share_file(1, bytes(256) + b"x"))])
        shares = checks_mpc.attachment_shares(data)
        self.assertEqual([n for n, _ in shares], [1, 2])
        self.assertEqual(checks_mpc.summary(shares), [[1, 257], [2, 300]])

    def test_attachment_shares_rejects_bad_files(self):
        for bad in (b"junk", share_file(3, bytes(300)), share_file(1, bytes(10))):
            with self.assertRaises(checks_mpc.JobError):
                checks_mpc.attachment_shares(chunk_with([("smilies-att-1.bin", bad)]))

    def test_inputs_have_the_layout_the_program_reads(self):
        P_MOD = checks_mpc.PRIME
        shares = [(1, checks_ref.name_field("a.txt") + b"abc"), (2, checks_ref.name_field("b.bin") + bytes(20))]
        n = len(shares)
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            checks_mpc.write_inputs(os.path.join(d, "p0"), 0, shares, True)
            checks_mpc.write_inputs(os.path.join(d, "p1"), 1, shares, False, masks=(5, 6), hash_sums_=[7, P_MOD - 1],
                                    link_bits=(1, 0))
            lines0 = open(os.path.join(d, "p0")).read().splitlines()
            lines1 = open(os.path.join(d, "p1")).read().splitlines()
        self.assertEqual(lines0[0], "0 1", "LNK allowed only for files of 8 bytes or more")
        self.assertEqual(lines0[1], "1", "strict policy")
        head, tail, fixed = [list(map(int, l.split())) for l in lines0[2:5]]
        self.assertEqual(len(head), n * (P.HEAD + P.GAP))
        self.assertEqual(len(tail), n * (P.TAIL + P.GAP))
        self.assertEqual(len(fixed), n * len(P.FIXED))
        self.assertEqual(head[:3], [97, 98, 99])
        self.assertEqual(fixed[P.fixed_index("name", 253) * n:][:2], [ord("t"), ord("n")], "position-major")
        self.assertEqual(lines0[5], "0 0", "no stage 5 sums: zeros")
        self.assertEqual(lines1[3], "7 %d" % (P_MOD - 1), "then the stage 5 sums")
        self.assertEqual(lines1[4], "1 0", "then the stage 9 bits")
        self.assertEqual(lines1[5], "5 6", "party 1's masks come last")
        self.assertEqual(lines1[:3], lines0[2:5], "both parties write the same layout")

    def test_parse_output(self):
        removed, shares = checks_mpc.parse_output("policy 3\nremove [0, 1]\nshares -5 7\n", 2)
        self.assertEqual(removed, [0, 1])
        self.assertEqual(shares, (checks_mpc.PRIME - 5, 7))
        self.assertEqual(checks_mpc.parse_output("policy 3\nremove 1\n", 1), ([1], None))
        with self.assertRaises(checks_mpc.JobError):
            checks_mpc.parse_output("policy 2\nremove 1\n", 1)
        with self.assertRaises(checks_mpc.JobError):
            checks_mpc.parse_output("remove [0]\n", 2)


if __name__ == "__main__":
    unittest.main()
