"""Tests for mpc-check with engine = mpc: two relays on 127.0.0.1 running the stage 2-4 job.

Run from lab/aws-opentofu:  python3 -m unittest discover -s tests -v

The protocol tests replace MP-SPDZ by a fake party that returns what the reference checker says.
The end-to-end test runs the real MP-SPDZ program; it needs MPSPDZ_DIR, an MP-SPDZ release
directory with semi-party.x in it, Player-Data keys for P0 and P1 (Scripts/setup-ssl.sh 2) and
checks/checks_policy.py + checks/smilies_checks.mpc in Programs/Source. Without it, it is skipped.
"""
import email
import email.policy
import os
import random
import secrets
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKS = os.path.join(HERE, "..", "checks")
sys.path.insert(0, CHECKS)
sys.path.insert(0, HERE)
import checks_mpc  # noqa: E402
import checks_ref  # noqa: E402
import dpf  # noqa: E402
import hashlib  # noqa: E402
import hashlist  # noqa: E402
import make_corpus  # noqa: E402
import test_mpc_check as base  # noqa: E402
from test_checks import chunk_with, share_file  # noqa: E402

mc = base.mc
CORPUS = {case: att for case, att, _ in make_corpus.corpus()}
MPSPDZ = os.environ.get("MPSPDZ_DIR", "")


def split(atts, seed=1):
    rng = random.Random(seed)
    a, b = [], []
    for att in atts:
        x = bytes(rng.randrange(256) for _ in att)
        a.append(x)
        b.append(bytes((p - q) % 256 for p, q in zip(att, x)))
    return a, b


def chunks(atts, total=2, keys=False):
    """The two chunks (relay A's and relay B's) of a message with these plaintext attachments;
    keys: with DPF key pairs for the SHA-256 and the MD5 of each file, as the add-in sends them."""
    a, b = split(atts)

    def key_areas(content):
        sha = dpf.generate(hashlib.sha256(content).digest())
        md5 = dpf.generate(hashlib.md5(content).digest())
        return sha[0] + md5[0], sha[1] + md5[1]
    pairs = [key_areas(att[256:]) if keys else (b"", b"") for att in atts]

    def files(shares, party):
        return [("smilies-body.bin", share_file(0, b"x", kind=1))] + \
            [("smilies-att-%d.bin" % (i + 1), share_file(i + 1, s, key=pairs[i][party])) for i, s in enumerate(shares)]
    return chunk_with(files(a, 0), 1, total), chunk_with(files(b, 1), 2, total)


def make_list(out_dir, files, extra_lines=(), md5_files=()):
    """A hash list (hashlist.py index) holding the SHA-256 and size of files, and the MD5 and
    size of md5_files."""
    extra = os.path.join(out_dir, "extra.txt")
    os.makedirs(out_dir, exist_ok=True)
    with open(extra, "w") as f:
        for data in files:
            f.write("%s %d\n" % (hashlib.sha256(data).hexdigest(), len(data)))
        for data in md5_files:
            f.write("%s %d\n" % (hashlib.md5(data).hexdigest(), len(data)))
        for line in extra_lines:
            f.write(line + "\n")
    return hashlist.build(os.path.join(out_dir, "no-clamav"), extra, out_dir)


def share_payload(out, number):
    """The decoded share file smilies-att-<number>.bin in a chunk, or None."""
    msg = email.message_from_bytes(out, policy=email.policy.compat32)
    for part in msg.walk():
        if (part.get_filename() or "") == "smilies-att-%d.bin" % number:
            return part.get_payload(decode=True)
    return None


def assert_name_only(test, out_a, out_b, number, att):
    """Both relays kept only a name-only share of a removed attachment, and the two rebuild its
    name field exactly (the add-in names it in the banner from these)."""
    shares = [share_payload(o, number) for o in (out_a, out_b)]
    for s in shares:
        test.assertIsNotNone(s, "the name-only share is kept")
        test.assertEqual(len(s), 18 + 256 + 4, "header, the name field, an empty key")
        test.assertEqual(int.from_bytes(s[10:18], "little"), 256)
    field = bytes((x + y) % 256 for x, y in zip(shares[0][18:274], shares[1][18:274]))
    test.assertEqual(field, att[:256], "the two name-field shares add up to the name field")


def with_id(data):
    return data.replace(b"X-MPC-ID: X\n", b"X-MPC-ID: " + base.ID.encode() + b"\n", 1)


class FakeParty:
    """Stands in for checks_mpc.run_party: answers with the reference verdict, as random shares."""

    def __init__(self, atts, fail_party=None, disagree=False, listed=()):
        self.removed, warn, _ = checks_ref.check_message(atts, listed_hashes=listed)
        self.r = (secrets.randbelow(mc.P), secrets.randbelow(mc.P))
        self.warn = warn
        self.fail_party = fail_party
        self.disagree = disagree
        self.calls = []
        self.sums = {}

    def __call__(self, mpspdz, party, shares, hosts, workdir, timeout, strict_encrypted=False, binary=None,
                 extra=(), rundir=None, hash_sums_=None):
        self.calls.append((party, [n for n, _ in shares], hosts))
        self.sums[party] = hash_sums_
        time.sleep(0.3)
        if party == self.fail_party:
            raise checks_mpc.JobError("fake failure")
        removed = list(self.removed)
        if self.disagree and party == 1:
            removed = removed + [99]
        if party == 0:
            result = "%d,%d" % ((-self.r[0]) % mc.P, (self.warn - self.r[1]) % mc.P)
        else:
            result = "%d,%d" % self.r
        return {"removed": removed, "result": result, "seconds": 0.3,
                "checks": checks_mpc.CHECKS if hash_sums_ is None else checks_mpc.CHECKS_WITH_HASHES}


class MpcRelays(base.TwoRelays):
    # The stub-engine tests of the base class don't apply here.
    locals().update({name: None for name in dir(base.TwoRelays) if name.startswith("test_")})

    def write_config(self, role, stub="pass", wait=30, engine="mpc", encrypted_zip="warn", lists=None):
        """lists: a directory of hash lists for this relay (default: none, so no stage 5)."""
        path = super().write_config(role, stub, wait)
        root = os.path.join(self.tmp.name, role)
        port = {"A": 14701, "B": 14702}
        with open(path) as f:
            text = f.read()
        text = text.replace("[mpc-check]\n", "[mpc-check]\nengine = %s\naddress = 127.0.0.1\nmpc_port = %d\n"
                            "checks_lib = %s\nwork = %s/work\nmpspdz = %s\nencrypted_zip = %s\nhashlists = %s\n"
                            % (engine, port[role], CHECKS, root, MPSPDZ or "/nonexistent", encrypted_zip,
                               lists or os.path.join(root, "no-lists")))
        text += "peer_mpc_port = %d\n" % port["B" if role == "A" else "A"]
        with open(path, "w") as f:
            f.write(text)
        if MPSPDZ:
            rundir = os.path.join(root, "work", "blue.mpc")
            os.makedirs(rundir, exist_ok=True)
            for sub in ("Programs", "Player-Data"):
                if not os.path.exists(os.path.join(rundir, sub)):
                    os.symlink(os.path.join(MPSPDZ, sub), os.path.join(rundir, sub))
        return path

    def run_message(self, atts, total=2, keys=False, lists=(None, None), **kw):
        a, b = chunks(atts, total, keys)
        self.start("A", lists=lists[0], **kw)
        self.start("B", lists=lists[1], **kw)
        self.enqueue("A", with_id(a))
        self.enqueue("B", with_id(b))
        (_, out_a), = self.outputs("A", 1, timeout=120)
        (_, out_b), = self.outputs("B", 1, timeout=120)
        return (out_a, self.malware(out_a)[1]), (out_b, self.malware(out_b)[1])

    def shares_sum(self, fa, fb):
        return [(int(x) + int(y)) % mc.P for x, y in zip(fa["result"].split(","), fb["result"].split(","))]


class Protocol(MpcRelays):
    def setUp(self):
        super().setUp()
        self.real_run_party = checks_mpc.run_party

    def tearDown(self):
        checks_mpc.run_party = self.real_run_party
        super().tearDown()

    def test_both_relays_get_the_verdict(self):
        atts = [CORPUS["pdf"], CORPUS["exe_as_pdf"], CORPUS["doc"]]
        fake = checks_mpc.run_party = FakeParty(atts)
        (out_a, fa), (out_b, fb) = self.run_message(atts)
        self.assertEqual((fa["checks"], fa["policy"], fa["removed"]), ("2,3,4", "2", "2"))
        self.assertEqual((fb["checks"], fb["policy"], fb["removed"]), ("2,3,4", "2", "2"))
        self.assertEqual(self.shares_sum(fa, fb), [0, 1], "block 0, warn 1 (the .doc)")
        for out in (out_a, out_b):
            self.assertIn(b"smilies-att-3.bin", out)
        assert_name_only(self, out_a, out_b, 2, atts[1])
        self.assertEqual(sorted(c[0] for c in fake.calls), [0, 1])
        self.assertEqual(fake.calls[0][2], ["127.0.0.1:14701", "127.0.0.1:14702"], "A is party 0")

    def test_files_outside_the_shares_are_taken_out(self):
        # A sender that put notepad.exe in the clear next to the share files (Outlook's hidden
        # blocked attachments did that): both relays take it out and say so in outside=.
        atts = [CORPUS["pdf"]]
        checks_mpc.run_party = FakeParty(atts)
        a, b = chunks(atts)
        extra = b"--B\nContent-Type: application/octet-stream; name=\"notepad.exe\"\n" \
                b"Content-Disposition: attachment; filename=\"notepad.exe\"\n" \
                b"Content-Transfer-Encoding: base64\n\nTVqQAAMAAAAEAAAA\n"
        a, b = (c.replace(b"--B--", extra + b"--B--") for c in (a, b))
        self.start("A")
        self.start("B")
        self.enqueue("A", with_id(a))
        self.enqueue("B", with_id(b))
        for role in ("A", "B"):
            (_, out), = self.outputs(role, 1, timeout=60)
            self.assertNotIn(b"notepad.exe", out)
            self.assertIn(b"smilies-att-1.bin", out)
            self.assertIn(b"smilies-body.bin", out)
            self.assertEqual(self.malware(out)[1]["outside"], "1")
            self.assertEqual(self.malware(out)[1]["removed"], "")

    def test_a_failed_job_goes_on_unchecked_at_both(self):
        atts = [CORPUS["pdf"]]
        checks_mpc.run_party = FakeParty(atts, fail_party=0)
        (_, fa), (_, fb) = self.run_message(atts)
        self.assertEqual((fa["result"], fb["result"]), ("unchecked", "unchecked"))

    def test_disagreeing_parties_mean_unchecked(self):
        atts = [CORPUS["pdf"], CORPUS["exe_as_pdf"]]
        checks_mpc.run_party = FakeParty(atts, disagree=True)
        (_, fa), _ = self.run_message(atts)
        self.assertEqual(fa["result"], "unchecked")

    def test_other_policy_at_the_peer_means_unchecked(self):
        atts = [CORPUS["pdf"]]
        checks_mpc.run_party = FakeParty(atts)
        a, b = chunks(atts)
        self.start("A", encrypted_zip="remove")
        self.start("B")
        self.enqueue("A", with_id(a))
        self.enqueue("B", with_id(b))
        (_, out), = self.outputs("A", 1, timeout=30)
        self.assertEqual(self.malware(out)[1]["result"], "unchecked")

    def test_no_attachments_gives_fresh_zero_shares(self):
        checks_mpc.run_party = FakeParty([])
        (_, fa), (_, fb) = self.run_message([])
        self.assertEqual(self.shares_sum(fa, fb), [0, 0])
        self.assertEqual(fa["checks"], "2,3,4")
        self.assertNotEqual(fa["result"], "0,0")

    def test_stage5_runs_with_a_common_hash_list(self):
        # Attachment 1 is listed by SHA-256, 2 by MD5, 3 by both, 4 not at all.
        atts = [CORPUS["pdf"], CORPUS["docx"], CORPUS["txt"], CORPUS["doc"]]
        body = [a[256:] for a in atts]
        listed = [hashlib.sha256(body[0]).digest(), hashlib.md5(body[1]).digest(),
                  hashlib.sha256(body[2]).digest(), hashlib.md5(body[2]).digest()]
        lists = os.path.join(self.tmp.name, "lists")
        make_list(lists, [body[0], body[2]], md5_files=[body[1], body[2]])
        fake = checks_mpc.run_party = FakeParty(atts, listed=listed)
        (out_a, fa), (out_b, fb) = self.run_message(atts, keys=True, lists=(lists, lists))
        self.assertEqual((fa["checks"], fa["removed"]), ("2,3,4,5", "1,2,3"))
        self.assertEqual((fb["checks"], fb["removed"]), ("2,3,4,5", "1,2,3"))
        sums = [(x + y) % mc.P for x, y in zip(fake.sums[0], fake.sums[1])]
        self.assertEqual(sums, [1, 1, 2, 0], "the relays' DPF sums count the listed hashes of each attachment")
        self.assertNotIn(0, fake.sums[0][:3], "each relay's own sum looks random")
        assert_name_only(self, out_a, out_b, 2, atts[1])

    def test_stage5_is_left_out_without_a_common_list(self):
        atts = [CORPUS["pdf"]]
        la, lb = os.path.join(self.tmp.name, "la"), os.path.join(self.tmp.name, "lb")
        make_list(la, [b"one"])
        make_list(lb, [b"two"])
        fake = checks_mpc.run_party = FakeParty(atts)
        (_, fa), (_, fb) = self.run_message(atts, keys=True, lists=(la, lb))
        self.assertEqual((fa["checks"], fb["checks"]), ("2,3,4", "2,3,4"))
        self.assertEqual(fake.sums, {0: None, 1: None})

    def test_more_than_two_shares_is_unchecked(self):
        atts = [CORPUS["pdf"]]
        checks_mpc.run_party = FakeParty(atts)
        a, _ = chunks(atts, total=3)
        self.start("A", wait=2)
        self.start("B", wait=2)
        self.enqueue("A", with_id(a))
        self.enqueue("B", with_id(chunks(atts, total=3)[1]))
        (_, out), = self.outputs("A", 1, timeout=30)
        self.assertEqual(self.malware(out)[1]["result"], "unchecked")


@unittest.skipUnless(MPSPDZ and os.path.exists(os.path.join(MPSPDZ, "semi-party.x")), "set MPSPDZ_DIR to run MP-SPDZ")
class EndToEnd(MpcRelays):
    def test_real_mpc_job_with_hash_list(self):
        # A harmless PDF whose MD5 is on the list is removed, and so is a DOCX listed by SHA-256;
        # the PDF's twin with one byte changed is not.
        listed = CORPUS["pdf"]
        twin = listed[:-1] + bytes([listed[-1] ^ 1])
        atts = [listed, twin, CORPUS["exe_as_pdf"], CORPUS["docx"]]
        lists = os.path.join(self.tmp.name, "lists")
        make_list(lists, [CORPUS["docx"][256:]], ["%s *" % ("ab" * 32), "%s *" % ("cd" * 16)], md5_files=[listed[256:]])
        (out_a, fa), (out_b, fb) = self.run_message(atts, keys=True, lists=(lists, lists))
        self.assertEqual((fa["checks"], fa["removed"]), ("2,3,4,5", "1,3,4"))
        self.assertEqual(fb["removed"], "1,3,4")
        self.assertEqual(self.shares_sum(fa, fb), [0, 0])

    def test_real_mpc_job(self):
        cases = ["pdf", "exe_as_pdf", "docm", "zip_with_exe", "locked_zip_pdf"]
        atts = [CORPUS[c] for c in cases]
        (out_a, fa), (out_b, fb) = self.run_message(atts)
        ref_removed, ref_warn, _ = checks_ref.check_message(atts)
        self.assertEqual(fa["removed"], ",".join(map(str, ref_removed)))
        self.assertEqual(fb["removed"], fa["removed"])
        self.assertEqual(self.shares_sum(fa, fb), [0, ref_warn])
        for n in ref_removed:
            assert_name_only(self, out_a, out_b, n, atts[n - 1])


if __name__ == "__main__":
    unittest.main()
