"""Tests for stage 5: the DPF evaluator against the add-in's vectors, the hash list builder, and
the relays' DPF sums.  Run from lab/aws-opentofu:  python3 -m unittest discover -s tests -v"""
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "checks"))
sys.path.insert(0, HERE)
import checks_mpc  # noqa: E402
import checks_ref  # noqa: E402
import dpf  # noqa: E402
import hashlist  # noqa: E402
import make_corpus  # noqa: E402


def fake_cvd(path, members, gz=True):
    """A ClamAV-style database: 512-byte "ClamAV-VDB:" header and a (gzip) tar of the members."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    with open(path, "wb") as f:
        f.write(b"ClamAV-VDB:test".ljust(512, b" ") + buf.getvalue())


class DpfVectors(unittest.TestCase):
    def test_matches_the_add_in(self):
        with open(os.path.join(HERE, "data", "dpf_vectors.json")) as f:
            vectors = json.load(f)
        d = dpf.Dpf()
        count = 0
        for v in vectors:
            points = [bytes.fromhex(x) for x, _, _ in v["points"]]
            for column, which in ((1, "key0"), (2, "key1")):
                key = dpf.DpfKey(bytes.fromhex(v[which]))
                self.assertEqual(d.evaluate_many(key, points), [p[column] for p in v["points"]])
                count += len(points)
            at_alpha = d.evaluate(dpf.DpfKey(bytes.fromhex(v["key0"])), bytes.fromhex(v["alpha"])) + \
                d.evaluate(dpf.DpfKey(bytes.fromhex(v["key1"])), bytes.fromhex(v["alpha"]))
            self.assertEqual(at_alpha % dpf.P, v["beta"])
        self.assertGreater(count, 0)

    def test_generated_pair_is_a_point_function(self):
        alpha = hashlib.sha256(b"alpha").digest()
        k0, k1 = (dpf.DpfKey(k) for k in dpf.generate(alpha))
        xs = [alpha, hashlib.sha256(b"beta").digest(), bytes([alpha[0] ^ 0x80]) + alpha[1:]]
        d = dpf.Dpf()
        sums = [(a + b) % dpf.P for a, b in zip(d.evaluate_many(k0, xs), d.evaluate_many(k1, xs))]
        self.assertEqual(sums, [1, 0, 0])

    def test_bad_keys_are_refused(self):
        k0, _ = dpf.generate(bytes(32))
        for bad in (b"", k0[:-1], k0 + b"\0", bytes([9]) + k0[1:]):
            with self.assertRaises(ValueError):
                dpf.DpfKey(bad)


class HashListBuild(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clam = os.path.join(self.tmp.name, "clamav")
        self.out = os.path.join(self.tmp.name, "out")
        os.makedirs(self.clam)

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_sha256_signatures_by_size(self):
        h = [hashlib.sha256(b"%d" % i).hexdigest() for i in range(5)]
        md5 = hashlib.md5(b"x").hexdigest()
        fake_cvd(os.path.join(self.clam, "main.cvd"), {
            "main.hsb": ("%s:100:Win.Test-1\n%s:100:Win.Test-2:73\n%s:50:Md5.Ignored\n# comment\n" % (h[0], h[1], md5)).encode(),
            "main.hdb": ("%s:100:Not.Read\n" % h[4]).encode(),
        })
        fake_cvd(os.path.join(self.clam, "daily.cld"), {
            "daily.hsb": ("%s:*:Any.Size\n%s:100:Dup\n" % (h[2], h[0])).encode(),
            "daily.hsu": ("%s:9:Pua.Not.Read\n" % hashlib.sha256(b"pua").hexdigest()).encode(),
        }, gz=False)
        extra = os.path.join(self.tmp.name, "extra.txt")
        with open(extra, "w") as f:
            f.write("%s 7   # a test file\n" % h[3].upper())
        list_id = hashlist.build(self.clam, extra, self.out)
        with hashlist.HashList(list_id, self.out) as hl:
            self.assertEqual(len(hl), 4, "MD5 and .hdb skipped, duplicate merged")
            self.assertEqual(hl.candidates(100), sorted(bytes.fromhex(x) for x in (h[0], h[1], h[2])))
            self.assertEqual(hl.candidates(7), sorted(bytes.fromhex(x) for x in (h[3], h[2])))
            self.assertEqual(hl.candidates(8), [bytes.fromhex(h[2])])
        self.assertEqual(hashlist.build(self.clam, extra, self.out), list_id, "same entries, same id")
        self.assertEqual(hashlist.available(self.out), [list_id])

    def test_keeps_the_newest_versions(self):
        extra = os.path.join(self.tmp.name, "extra.txt")
        ids = []
        for i in range(4):
            with open(extra, "w") as f:
                f.write("%s %d\n" % (hashlib.sha256(b"%d" % i).hexdigest(), i))
            ids.append(hashlist.build(self.clam, extra, self.out, keep=2))
            os.utime(os.path.join(self.out, "sha256-%s.idx" % ids[-1]), (1e9 + i, 1e9 + i))
        self.assertEqual(hashlist.available(self.out), [ids[3], ids[2]])

    def test_empty_list(self):
        list_id = hashlist.build(self.clam, None, self.out)
        with hashlist.HashList(list_id, self.out) as hl:
            self.assertEqual(hl.candidates(10), [])

    def test_bad_extra_line(self):
        extra = os.path.join(self.tmp.name, "extra.txt")
        with open(extra, "w") as f:
            f.write("not-a-hash 5\n")
        with self.assertRaises(ValueError):
            hashlist.build(self.clam, extra, self.out)


class HashSums(unittest.TestCase):
    def test_sums_mark_listed_files(self):
        files = [b"harmless", b"evil" * 10, b"other"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        extra = os.path.join(tmp.name, "extra.txt")
        with open(extra, "w") as f:
            f.write("%s %d\n" % (hashlib.sha256(files[1]).hexdigest(), len(files[1])))
            f.write("%s *\n" % hashlib.sha256(files[2]).hexdigest())
        list_id = hashlist.build(os.path.join(tmp.name, "none"), extra, tmp.name)
        pairs = [dpf.generate(hashlib.sha256(x).digest()) for x in files]
        name = bytes(256)
        party = [[(i + 1, name + x, pairs[i][p]) for i, x in enumerate(files)] for p in (0, 1)]
        party[0].append((4, name + b"no key", None))
        party[1].append((4, name + b"no key", None))
        with hashlist.HashList(list_id, tmp.name) as hl:
            s0, s1 = checks_mpc.hash_sums(party[0], hl), checks_mpc.hash_sums(party[1], hl)
        self.assertEqual([(a + b) % dpf.P for a, b in zip(s0, s1)], [0, 1, 1, 0])
        self.assertEqual(checks_mpc.hash_sums(party[0], None), [0, 0, 0, 0])

    def test_reference_checker_removes_listed(self):
        att = dict((c, a) for c, a, _ in make_corpus.corpus())["pdf"]
        removed, _, bits = checks_ref.check_message([att], listed_hashes=[hashlib.sha256(att[256:]).digest()])
        self.assertEqual(removed, [1])
        self.assertEqual(bits[0]["listed"], 1)
        self.assertEqual(checks_ref.check_message([att])[0], [])


class KeysInChunks(unittest.TestCase):
    def test_attachment_files_reads_the_keys(self):
        from test_checks import chunk_with, share_file
        k0, _ = dpf.generate(bytes(32))
        data = chunk_with([("smilies-att-1.bin", share_file(1, bytes(300), key=k0)),
                           ("smilies-att-2.bin", share_file(2, bytes(260)))])
        files = checks_mpc.attachment_files(data)
        self.assertEqual([(n, len(s), k) for n, s, k in files], [(1, 300, k0), (2, 260, None)])


if __name__ == "__main__":
    unittest.main()
