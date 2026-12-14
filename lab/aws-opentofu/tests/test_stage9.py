"""Tests for stage 9 (links, method B): link finding, candidates, lists, and the MPC programs
against the plaintext reference.  Run from lab/aws-opentofu:
    python3 -m unittest discover -s tests -v
The MPC tests need MP-SPDZ (MPSPDZ_DIR, as for test_mpc_engine) with links_params.py,
smilies_links_find.mpc and smilies_links_tag.mpc in Programs/Source; without it they are skipped."""
import os
import secrets
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "checks"))
sys.path.insert(0, HERE)
import checks_mpc  # noqa: E402
import linklist  # noqa: E402
import links  # noqa: E402
import links_params as L  # noqa: E402

MPSPDZ = os.environ.get("MPSPDZ_DIR", "")


def pieces(link, scheme_len):
    _, _, out = links.reference_candidates(link, scheme_len)
    return sorted(p.decode() for p in out)


class Candidates(unittest.TestCase):
    def test_host_suffixes_and_whole_link(self):
        self.assertEqual(pieces(b"https://login.Evil.com/a/b?c=1 more", 8),
                         sorted(["login.Evil.com", "Evil.com", "com", "login.Evil.com/a/b?c=1"]))

    def test_only_a_trailing_slash_or_period_is_dropped(self):
        self.assertNotIn("phish.test/login", pieces(b"https://phish.test/login2 ", 8), "login2 isn't login")
        self.assertNotIn("phish.test/logi", pieces(b"https://phish.test/login ", 8))
        for link in (b"https://phish.test/login/ ", b"https://phish.test/login. ", b"https://phish.test/login/. ",
                     b"https://phish.test/login, ", b"https://phish.test/login) ", b"https://phish.test/login!) "):
            self.assertIn("phish.test/login", pieces(link, 8), link)

    def test_port_userinfo_and_www(self):
        self.assertIn("evil.net", pieces(b"https://paypal.com@evil.net/x ", 8), "the host after @")
        self.assertIn("evil.org", pieces(b"http://evil.org:8080/x ", 7), "the host ends at the port")
        self.assertIn("example.org", pieces(b"www.example.org/a. ", 0))
        self.assertIn("www.example.org/a", pieces(b"www.example.org/a. ", 0), "trailing period dropped")
        self.assertIn("www.example.org", pieces(b"www.example.org/. ", 0), "trailing /. dropped")

    def test_paths_are_not_hosts(self):
        self.assertNotIn("evil.com", pieces(b"https://good.com/redirect/evil.com/p ", 8))

    def test_short_links(self):
        self.assertEqual(pieces(b"http://ab ", 7), ["ab"], "a host, too short to look up whole")


class Finding(unittest.TestCase):
    def test_markers_and_www_after_a_scheme(self):
        found = {"https": [10], "http": [40], "www": [18, 60]}
        self.assertEqual(links.links_from_markers(found), [(10, 8), (40, 7), (60, 0)])

    def test_reference_is_caseless(self):
        body = b"x HTTPS://A.b/ y Www.c.d z hTTp://e.f"
        self.assertEqual(links.reference_links(body), [(2, 8), (17, 0), (27, 7)])

    def test_the_whole_body_in_overlapping_pieces(self):
        self.assertEqual(links.chunks(1500), [(0, 1500, 2048)])
        self.assertEqual(links.chunks(0), [(0, 0, 1024)])
        step = L.CHUNK - L.OVERLAP
        self.assertEqual(links.chunks(L.CHUNK + 100),
                         [(0, L.CHUNK, L.CHUNK), (step, L.CHUNK + 100 - step, 1024)])
        # a marker that starts in the last OVERLAP bytes of a piece is whole in the next one
        for pos in range(L.CHUNK - 10, L.CHUNK):
            covered = [s for s, n, _ in links.chunks(L.CHUNK + 50) if s <= pos and pos + 8 <= s + n]
            self.assertTrue(covered, pos)
        far = b"a" * 300000 + b" https://evil.test/x "
        self.assertEqual(links.reference_links(far), [(300001, 8)])
        self.assertEqual(links.reference_bits(far, {L.fingerprint(b"evil.test")}, set()), (1, 0))

    def test_many_links_in_batches(self):
        many = b" ".join(b"https://h%d.test/" % i for i in range(150))
        found = links.reference_links(many)
        self.assertEqual(len(found), 150)
        self.assertEqual([len(b) for b in links.batches(found)], [64, 64, 22])
        self.assertEqual(links.reference_bits(many, {L.fingerprint(b"h149.test")}, set()), (1, 0))

    def test_body_share_from_a_chunk(self):
        from test_checks import chunk_with, share_file
        data = chunk_with([("smilies-body.bin", share_file(0, b"hello", kind=1))])
        self.assertEqual(links.body_share(data), b"hello")
        self.assertIsNone(links.body_share(chunk_with([])))


class Lists(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(linklist.normalize_link("HTTPS://Evil.com/a/#frag"), b"Evil.com/a")
        self.assertEqual(linklist.normalize_link("www.x.org/"), b"www.x.org")
        self.assertIsNone(linklist.normalize_link("ftp://x.org/a"))
        self.assertIsNone(linklist.normalize_link("https://x.org/a b"), "a space can't be in a link")
        self.assertEqual(linklist.normalize_domain("evil.com."), b"evil.com")
        self.assertIsNone(linklist.normalize_domain("com"), "a bare TLD would match everything")

    def test_build_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            extra = os.path.join(d, "extra.txt")
            with open(extra, "w") as f:
                f.write("# comment\nmalware domain evil.test\nphishing link https://p.test/x#y\nphishing link ftp://no\n")
            list_id = linklist.build(d, extra, download=False)
            got_id, lists = linklist.load(d)
            self.assertEqual(got_id, list_id)
            self.assertEqual(lists["malware"], [L.fingerprint(b"evil.test")])
            self.assertEqual(lists["phishing"], [L.fingerprint(b"p.test/x")])
            self.assertEqual(linklist.build(d, extra, download=False), list_id, "same entries, same id")
            with open(extra, "w") as f:
                f.write("spam link https://x.test/\n")
            with self.assertRaises(ValueError):
                linklist.build(d, extra, download=False)

    def test_urlhaus_csv_cut_off(self):
        raw = (b'# URLhaus\n"1","2026-12-01","http://a.test/x","online","malware_download","exe","l","r"\n'
               b'"2","2026-12-01","https://b.test/y","offline","malware_download","exe","l","r"\n"3","2026-12-01","http://c.te')
        self.assertEqual(linklist.urlhaus_links(raw), ["http://a.test/x", "https://b.test/y"])

    def test_tags_and_hits(self):
        keys = links.new_keys()
        m = links.list_tags(keys, [L.fingerprint(b"evil.test")])
        self.assertEqual(links.unpack(links.pack(m)), m)
        self.assertEqual(links.hits([5, m[0]], set(m), set()), (1, 0))
        self.assertEqual(links.hits([5], set(m), set()), (0, 0))
        self.assertNotEqual(m, links.list_tags(links.new_keys(), [L.fingerprint(b"evil.test")]), "new key, new tags")


@unittest.skipUnless(MPSPDZ and os.path.exists(os.path.join(MPSPDZ, "semi-party.x")), "set MPSPDZ_DIR to run MP-SPDZ")
class Programs(unittest.TestCase):
    """The two MPC programs give the same as the plaintext reference."""

    def both(self, name, inputs):
        res, err = [None, None], []
        port = 15000 + secrets.randbelow(2000)
        hosts = ["127.0.0.1:%d" % port, "127.0.0.1:%d" % (port + 1)]
        tmp = tempfile.mkdtemp()

        def go(p):
            try:
                res[p] = checks_mpc.run_program(MPSPDZ, p, name, inputs[p], hosts, os.path.join(tmp, "P%d" % p), 600)
            except Exception as e:
                err.append(e)
        threads = [threading.Thread(target=go, args=(p,)) for p in (0, 1)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        if err:
            raise err[0]
        return res

    def test_programs_match_the_reference(self):
        body = (b"Dear user, log in at HTTPS://Login.Evil.com/path/x?y=1, or www.Example.org/a/. today.\r\n"
                b"<a href=\"https://paypal.com@evil.net/x\">Pay</a> http://1.2.3.4:80/z https://good.com/r/evil.com/p "
                + "and café https://xn--caf-dma.test/ — http://ab".encode("utf-8"))
        a = bytes(secrets.randbelow(256) for _ in body)
        b = bytes((x - y) % 256 for x, y in zip(body, a))
        (start, n, size), = links.chunks(len(body))
        name = checks_mpc.compile_any(MPSPDZ, links.FIND, [str(size)], ["links_params.py"])
        out = self.both(name, [links.find_inputs(a, start, n, size), links.find_inputs(b, start, n, size)])
        found = [links.links_from_markers(links.parse_markers(o)) for o in out]
        self.assertEqual(found[0], found[1])
        self.assertEqual(found[0], links.reference_links(body))
        keys = links.new_keys()
        in0, n = links.tag_inputs(0, a, found[0], keys)
        in1, _ = links.tag_inputs(1, b, found[0])
        name = checks_mpc.compile_any(MPSPDZ, links.TAG, [str(n)], ["links_params.py"])
        out = self.both(name, [in0, in1])
        tags = links.parse_tags(out[1], n)
        self.assertNotIn("tags", out[0], "relay A sees no tags")
        _, expected = links.reference_tags(body, keys)
        self.assertEqual(len(tags), L.SLOTS * n)
        self.assertTrue(set(expected) <= set(tags), "every valid candidate's tag is there")
        for listed, hit in ((b"evil.com", 1), (b"evil.net", 1), (b"login.evil.com/path/x?y=1", 1),
                            (b"www.example.org/a", 1), (b"1.2.3.4", 1), (b"example.org", 1), (b"good.com/r", 0),
                            (b"vil.com", 0), (b"evil.co", 0), (b"login.evil.com/path/x?y=", 0),
                            (b"1.2.3.4:80/z", 1), (b"1.2.3.4:80/", 0)):
            self.assertEqual(int(L.prf(keys, L.fingerprint(listed)) in set(tags)), hit, listed)

    def test_run_links_in_pieces_and_batches(self):
        # Small pieces and batches, so that the piece boundaries and batches are exercised: a
        # marker cut by a boundary, a listed link in the last piece and the last batch.
        old = (L.CHUNK, L.BATCH)
        L.CHUNK, L.BATCH = 1024, 2
        try:
            body = (b"x" * (1024 - 4) + b"https://one.test/ " + b"y" * 1500 + b" https://two.test/a www.three.test "
                    + b"z" * 900 + b" http://cdn.EVIL.test/f.exe")
            a = bytes(secrets.randbelow(256) for _ in body)
            b = bytes((x - y) % 256 for x, y in zip(body, a))
            keys = links.new_keys()
            lists = (links.list_tags(keys, [L.fingerprint(b"evil.test")]), links.list_tags(keys, [L.fingerprint(b"two.test/a")]))
            res = [None, None]
            port = 15000 + secrets.randbelow(2000)
            hosts = ["127.0.0.1:%d" % port, "127.0.0.1:%d" % (port + 1)]
            tmp = tempfile.mkdtemp()

            def go(p):
                res[p] = links.run_links(MPSPDZ, p, (a, b)[p], hosts, os.path.join(tmp, "P%d" % p), 600,
                                         keys=keys if p == 0 else None, lists=lists if p == 1 else None)
            threads = [threading.Thread(target=go, args=(p,)) for p in (0, 1)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            self.assertEqual(links.reference_links(body), [(1020, 8), (2539, 8), (2558, 0), (3474, 7)])
            self.assertEqual(res[1]["links"], 4)
            self.assertEqual(res[1]["bits"], (1, 1))
            self.assertEqual(res[1]["runs"], 4 + 2, "four pieces, two batches")
            self.assertIsNone(res[0]["bits"])
        finally:
            L.CHUNK, L.BATCH = old


if __name__ == "__main__":
    unittest.main()
