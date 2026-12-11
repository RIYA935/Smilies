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

    def test_vectors_cover_both_sizes(self):
        with open(os.path.join(HERE, "data", "dpf_vectors.json")) as f:
            sizes = {len(v["alpha"]) // 2 for v in json.load(f)}
        self.assertEqual(sizes, {32, 16}, "SHA-256 and MD5 sized keys from the add-in")

    def test_generated_pair_is_a_point_function(self):
        d = dpf.Dpf()
        for h in (hashlib.sha256, hashlib.md5):
            alpha = h(b"alpha").digest()
            k0, k1 = (dpf.DpfKey(k) for k in dpf.generate(alpha))
            self.assertEqual(k0.domain_bits, 8 * len(alpha))
            xs = [alpha, h(b"beta").digest(), bytes([alpha[0] ^ 0x80]) + alpha[1:], alpha[:-1] + bytes([alpha[-1] ^ 1])]
            sums = [(a + b) % dpf.P for a, b in zip(d.evaluate_many(k0, xs), d.evaluate_many(k1, xs))]
            self.assertEqual(sums, [1, 0, 0, 0])
            with self.assertRaises(ValueError):
                d.evaluate(k0, bytes(48 - len(alpha)))   # the other size

    def test_key_lengths_and_splitting(self):
        sha = dpf.generate(bytes(32))[0]
        md5 = dpf.generate(bytes(16))[0]
        self.assertEqual((len(sha), len(md5)), (4381, 2205))
        self.assertEqual(dpf.split_keys(sha + md5), [sha, md5])
        self.assertEqual(dpf.split_keys(b""), [])
        for bad in (sha + md5[:-1], sha + b"\1\2\3", sha[:2] + bytes([64, 0]) + sha[4:]):
            with self.assertRaises(ValueError):
                dpf.split_keys(bad)

    def test_bad_keys_are_refused(self):
        k0, _ = dpf.generate(bytes(32))
        for bad in (b"", k0[:-1], k0 + b"\0", bytes([9]) + k0[1:], k0[:2] + bytes([128, 0]) + k0[4:]):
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

    def test_reads_md5_and_sha256_signatures_by_size(self):
        h = [hashlib.sha256(b"%d" % i).hexdigest() for i in range(5)]
        m = [hashlib.md5(b"%d" % i).hexdigest() for i in range(5)]
        sha1 = hashlib.sha1(b"x").hexdigest()
        fake_cvd(os.path.join(self.clam, "main.cvd"), {
            "main.hsb": ("%s:100:Win.Test-1\n%s:100:Win.Test-2:73\n%s:100:Md5.In.Hsb\n%s:50:Sha1.Skipped\n# comment\n"
                         % (h[0], h[1], m[0], sha1)).encode(),
            "main.hdb": ("%s:100:Md5.Test\n%s:7:Md5.Small\n" % (m[1], m[2])).encode(),
            "main.ndb": ("%s:100:Not.A.Hash.List\n" % h[4]).encode(),
        })
        fake_cvd(os.path.join(self.clam, "daily.cld"), {
            "daily.hsb": ("%s:*:Any.Size\n%s:100:Dup\n" % (h[2], h[0])).encode(),
            "daily.hdb": ("%s:*:Md5.Any.Size\n%s:100:Dup\n" % (m[3], m[1])).encode(),
            "daily.hsu": ("%s:9:Pua.Not.Read\n" % hashlib.sha256(b"pua").hexdigest()).encode(),
            "daily.hdu": ("%s:9:Pua.Not.Read\n" % hashlib.md5(b"pua").hexdigest()).encode(),
        }, gz=False)
        extra = os.path.join(self.tmp.name, "extra.txt")
        with open(extra, "w") as f:
            f.write("%s 7   # a test file\n" % h[3].upper())
            f.write("%s 8\n" % m[4])
        list_id = hashlist.build(self.clam, extra, self.out)
        sha = lambda *i: sorted(bytes.fromhex(h[k]) for k in i)  # noqa: E731
        md5 = lambda *i: sorted(bytes.fromhex(m[k]) for k in i)  # noqa: E731
        with hashlist.HashList(list_id, self.out) as hl:
            self.assertEqual(len(hl), 9, "SHA-1, .ndb and PUA lists skipped, duplicates merged")
            self.assertEqual(hl.candidates(100), (sha(0, 1, 2), md5(0, 1, 3)))
            self.assertEqual(hl.candidates(7), (sha(3, 2), md5(2, 3)))
            self.assertEqual(hl.candidates(8), (sha(2), md5(4, 3)))
            self.assertEqual(hl.candidates(9), (sha(2), md5(3)), "only the any-size entries")
        with open(os.path.join(self.out, "hashes-%s.json" % list_id)) as f:
            info = json.load(f)
        self.assertEqual((info["sha256"], info["md5"], info["any_size"]), (4, 5, 2))
        self.assertEqual(info["sources"]["main.cvd/main.hsb"], {"sha256": 2, "md5": 1, "other": 1})
        self.assertEqual(hashlist.build(self.clam, extra, self.out), list_id, "same entries, same id")
        self.assertEqual(hashlist.available(self.out), [list_id])

    def test_keeps_the_newest_versions(self):
        extra = os.path.join(self.tmp.name, "extra.txt")
        ids = []
        for i in range(4):
            with open(extra, "w") as f:
                f.write("%s %d\n" % (hashlib.sha256(b"%d" % i).hexdigest(), i))
            ids.append(hashlist.build(self.clam, extra, self.out, keep=2))
            os.utime(os.path.join(self.out, "hashes-%s.idx" % ids[-1]), (1e9 + i, 1e9 + i))
        self.assertEqual(hashlist.available(self.out), [ids[3], ids[2]])

    def test_empty_list(self):
        list_id = hashlist.build(self.clam, None, self.out)
        with hashlist.HashList(list_id, self.out) as hl:
            self.assertEqual(hl.candidates(10), ([], []))

    def test_bad_extra_line(self):
        extra = os.path.join(self.tmp.name, "extra.txt")
        with open(extra, "w") as f:
            f.write("not-a-hash 5\n")
        with self.assertRaises(ValueError):
            hashlist.build(self.clam, extra, self.out)


class HashSums(unittest.TestCase):
    def test_sums_mark_listed_files(self):
        # 1: not listed; 2: listed by SHA-256; 3: SHA-256 listed for any size; 4: listed by MD5;
        # 5: by both; 6: no keys; 7: only a SHA-256 key, but listed by MD5 (a sender leaving the
        # MD5 key out: missed here, refused by the recipient's add-in); 8: broken keys.
        files = [b"harmless", b"evil" * 10, b"other", b"old malware", b"famous", b"no key", b"md5 left out", b"junk"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        extra = os.path.join(tmp.name, "extra.txt")
        with open(extra, "w") as f:
            f.write("%s %d\n" % (hashlib.sha256(files[1]).hexdigest(), len(files[1])))
            f.write("%s *\n" % hashlib.sha256(files[2]).hexdigest())
            for x in (files[3], files[4], files[6]):
                f.write("%s %d\n" % (hashlib.md5(x).hexdigest(), len(x)))
            f.write("%s %d\n" % (hashlib.sha256(files[4]).hexdigest(), len(files[4])))
            f.write("%s %d\n" % (hashlib.md5(b"other size").hexdigest(), len(files[3]) + 1))
        list_id = hashlist.build(os.path.join(tmp.name, "none"), extra, tmp.name)

        def areas(x):
            sha, md5 = dpf.generate(hashlib.sha256(x).digest()), dpf.generate(hashlib.md5(x).digest())
            return sha[0] + md5[0], sha[1] + md5[1]
        keys = [areas(x) for x in files[:5]]
        keys.append((None, None))
        sha_only = dpf.generate(hashlib.sha256(files[6]).digest())
        keys.append(sha_only)
        keys.append((b"\1\2\3", b""))
        name = bytes(256)
        party = [[(i + 1, name + x, keys[i][p]) for i, x in enumerate(files)] for p in (0, 1)]
        with hashlist.HashList(list_id, tmp.name) as hl:
            s0, s1 = checks_mpc.hash_sums(party[0], hl), checks_mpc.hash_sums(party[1], hl)
        self.assertEqual([(a + b) % dpf.P for a, b in zip(s0, s1)], [0, 1, 1, 1, 2, 0, 0, 0])
        self.assertEqual(checks_mpc.hash_sums(party[0], None), [0] * len(files))

    def test_reference_checker_removes_listed(self):
        att = dict((c, a) for c, a, _ in make_corpus.corpus())["pdf"]
        for h in (hashlib.sha256, hashlib.md5):
            removed, _, bits = checks_ref.check_message([att], listed_hashes=[h(att[256:]).digest()])
            self.assertEqual(removed, [1])
            self.assertEqual(bits[0]["listed"], 1)
        self.assertEqual(checks_ref.check_message([att])[0], [])


class KeysInChunks(unittest.TestCase):
    def test_attachment_files_reads_the_keys(self):
        from test_checks import chunk_with, share_file
        area = dpf.generate(bytes(32))[0] + dpf.generate(bytes(16))[0]
        data = chunk_with([("smilies-att-1.bin", share_file(1, bytes(300), key=area)),
                           ("smilies-att-2.bin", share_file(2, bytes(260)))])
        files = checks_mpc.attachment_files(data)
        self.assertEqual([(n, len(s), k) for n, s, k in files], [(1, 300, area), (2, 260, None)])
        self.assertEqual([len(k) for k in dpf.split_keys(files[0][2])], [4381, 2205])


if __name__ == "__main__":
    unittest.main()
