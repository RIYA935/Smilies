"""Tests for templates/mpc-check.py: header handling, and two relays running the stub job.

Run from lab/aws-opentofu:  python3 -m unittest discover -s tests -v
No Postfix needed: sendmail is replaced by a script that saves what it is given.
"""
import email
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "templates", "mpc-check.py")
spec = importlib.util.spec_from_file_location("mpc_check", SCRIPT)
mc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mc)

P = mc.P
ID = "6F1C2D3E-0000-4000-8000-000000000001"


def chunk(index, via, extra_headers=b"", attachments=2):
    parts = [
        b"--B\n"
        b"Content-Type: text/plain\n\n"
        b"This is one share of an MPC message.\n",
    ]
    for n in range(attachments + 1):
        name = b"smilies-body.bin" if n == 0 else b"smilies-att-%d.bin" % n
        parts.append(
            b"--B\n"
            b"Content-Type: application/octet-stream; name=\"" + name + b"\"\n"
            b"Content-Disposition: attachment; filename=\"" + name + b"\"\n"
            b"Content-Transfer-Encoding: base64\n\n"
            b"U01MUwICAAA=\n")
    return (b"Received: from mail.green.mpc\n" + extra_headers +
            b"X-MPC-Via: " + via.encode() + b"\n"
            b"X-MPC-ID: " + ID.encode() + b"\n"
            b"X-MPC-Chunk: [%03d/002]\n" % index +
            b"X-MPC-Scheme: additive-b256\n"
            b"MIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; boundary=\"B\"\n\n" +
            b"".join(parts) + b"--B--\n")


class HeaderTests(unittest.TestCase):
    def test_strip_removes_every_copy_with_folded_lines(self):
        data = (b"Received: x\nX-MPC-Malware: forged; v=1;\n  id=1; result=0,0\nSubject: hi\n"
                b"x-mpc-malware: another\n\nbody\nX-MPC-Malware: in the body stays\n")
        out = mc.strip_header(data, "X-MPC-Malware")
        self.assertEqual(out, b"Received: x\nSubject: hi\n\nbody\nX-MPC-Malware: in the body stays\n")

    def test_get_and_add_header(self):
        data = b"X-MPC-ID:\n  abc\nSubject: s\n\nbody"
        self.assertEqual(mc.get_header(data, "x-mpc-id"), "abc")
        self.assertIsNone(mc.get_header(data, "From"))
        self.assertTrue(mc.add_header(data, "X-A", "1").startswith(b"X-A: 1\nX-MPC-ID:"))
        crlf = b"Subject: s\r\n\r\nbody"
        self.assertTrue(mc.add_header(crlf, "X-A", "1").startswith(b"X-A: 1\r\n"))

    def test_remove_attachments(self):
        data = chunk(1, "relay.a")
        out, found = mc.remove_attachments(data, [2, 9])
        self.assertEqual(found, [2])
        self.assertIn(b"smilies-att-1.bin", out)
        self.assertNotIn(b"smilies-att-2.bin", out)
        self.assertIn(b"X-MPC-ID: " + ID.encode(), out)
        self.assertEqual(mc.remove_attachments(data, []), (data, []))

    def test_stub_shares(self):
        cfg = mc.Config()
        for mode, bits in (("pass", (0, 0)), ("warn", (0, 1)), ("block", (1, 0)), ("remove:2", (0, 0))):
            cfg.stub_verdict = mode
            a, b, removed, checks = mc.stub_job(cfg)
            sums = [(int(x) + int(y)) % P for x, y in zip(a.split(","), b.split(","))]
            self.assertEqual(tuple(sums), bits, mode)
            self.assertEqual(checks, "none")
            self.assertEqual(removed, [2] if mode.startswith("remove") else [])
        cfg.stub_verdict = "unchecked"
        self.assertEqual(mc.stub_job(cfg)[:2], ("unchecked", "unchecked"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TwoRelays(unittest.TestCase):
    """relay A and relay B for blue.mpc, on 127.0.0.1, each with its own spool and fake sendmail."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ports = {"A": free_port(), "B": free_port()}
        self.names = {"A": "relay.provider-a.test", "B": "relay.provider-b.test"}
        self.daemons = {}
        for role in ("A", "B"):
            root = os.path.join(self.tmp.name, role)
            os.makedirs(os.path.join(root, "out"))
            sendmail = os.path.join(root, "sendmail")
            with open(sendmail, "w") as f:
                f.write("#!/bin/sh\n"
                        "out=%s/out/$(date +%%s%%N)\n"
                        "printf '%%s\\n' \"$@\" > \"$out.args\"\n"
                        "cat > \"$out.eml\"\n" % root)
            os.chmod(sendmail, 0o755)

    def write_config(self, role, stub="pass", wait=30):
        other = "B" if role == "A" else "A"
        root = os.path.join(self.tmp.name, role)
        path = os.path.join(root, "mpc-check.conf")
        with open(path, "w") as f:
            f.write("[mpc-check]\nname = %s\nlisten = 127.0.0.1:%d\nspool = %s/spool\nsendmail = %s/sendmail\n"
                    "partner_wait_seconds = %s\npoll_seconds = 0.2\nstub_verdict = %s\n\n"
                    "[domain blue.mpc]\npeer = %s\npeer_address = 127.0.0.1\npeer_port = %d\nrole = %s\n"
                    % (self.names[role], self.ports[role], root, root, wait, stub, self.names[other], self.ports[other], role))
        return path

    def start(self, role, **kw):
        cfg = mc.load_config(self.write_config(role, **kw))
        d = mc.Daemon(cfg)
        t = threading.Thread(target=d.serve, daemon=True)
        t.start()
        self.daemons[role] = d
        time.sleep(0.2)
        return d

    def tearDown(self):
        for d in self.daemons.values():
            d.stop.set()
            d.wake.set()
        time.sleep(0.5)
        self.tmp.cleanup()

    def enqueue(self, role, data, recipients=("bob@blue.mpc",), sender="alice@green.mpc"):
        conf = os.path.join(self.tmp.name, role, "mpc-check.conf")
        r = subprocess.run([sys.executable, SCRIPT, "--config", conf, "enqueue", "-f", sender, "--"] + list(recipients),
                           input=data, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def outputs(self, role, count, timeout=10):
        out = os.path.join(self.tmp.name, role, "out")
        deadline = time.time() + timeout
        while time.time() < deadline:
            files = sorted(f for f in os.listdir(out) if f.endswith(".eml"))
            if len(files) >= count:
                time.sleep(0.1)
                result = []
                for f in files:
                    with open(os.path.join(out, f), "rb") as fh:
                        data = fh.read()
                    with open(os.path.join(out, f[:-4] + ".args")) as fh:
                        args = fh.read().split("\n")[:-1]
                    result.append((args, data))
                return result
            time.sleep(0.1)
        self.fail("%s passed on %d message(s), expected %d" % (role, len(os.listdir(out)) // 2, count))

    @staticmethod
    def malware(data):
        values = [v for k, v in email.message_from_bytes(data).items() if k.lower() == "x-mpc-malware"]
        assert len(values) == 1, values
        fields = dict(p.strip().split("=", 1) for p in values[0].split(";")[1:])
        return values[0].split(";")[0].strip(), fields

    def config_dir(self, role):
        return os.path.join(self.tmp.name, role)

    def test_shares_add_up_and_forged_header_is_replaced(self):
        self.start("A")
        self.start("B")
        forged = b"X-MPC-Malware: relay.provider-a.test; v=1; id=" + ID.encode() + b"; result=pass\n"
        self.enqueue("A", chunk(1, self.names["A"], extra_headers=forged))
        self.enqueue("B", chunk(2, self.names["B"]))
        (args_a, out_a), = self.outputs("A", 1)
        (args_b, out_b), = self.outputs("B", 1)

        self.assertEqual(args_a, ["-G", "-i", "-f", "alice@green.mpc", "--", "bob@blue.mpc"])
        relay_a, fa = self.malware(out_a)
        relay_b, fb = self.malware(out_b)
        self.assertEqual((relay_a, relay_b), (self.names["A"], self.names["B"]))
        self.assertEqual(fa["id"], ID)
        self.assertEqual(fa["checks"], "none")
        sums = [(int(x) + int(y)) % P for x, y in zip(fa["result"].split(","), fb["result"].split(","))]
        self.assertEqual(sums, [0, 0], "pass: both bits 0")
        self.assertNotEqual(fa["result"], "0,0", "the shares look random")
        self.assertIn(b"smilies-att-2.bin", out_a, "nothing removed")

    def test_chunk_that_arrives_later_waits(self):
        self.start("A")
        self.start("B")
        self.enqueue("A", chunk(1, self.names["A"]))
        time.sleep(1.0)
        self.assertEqual(os.listdir(os.path.join(self.config_dir("A"), "out")), [], "A waits for B's chunk")
        self.enqueue("B", chunk(2, self.names["B"]))
        self.outputs("A", 1)
        self.outputs("B", 1)

    def test_partner_never_arrives(self):
        self.start("A", wait=1)
        self.start("B", wait=1)
        self.enqueue("A", chunk(1, self.names["A"]))
        (_, out), = self.outputs("A", 1, timeout=8)
        self.assertEqual(self.malware(out)[1]["result"], "unchecked")

    def test_remove_mode(self):
        self.start("A", stub="remove:2")
        self.start("B", stub="remove:2")
        self.enqueue("A", chunk(1, self.names["A"]))
        self.enqueue("B", chunk(2, self.names["B"]))
        for role in ("A", "B"):
            (_, out), = self.outputs(role, 1)
            self.assertEqual(self.malware(out)[1]["removed"], "2")
            self.assertNotIn(b"smilies-att-2.bin", out)
            self.assertIn(b"smilies-att-1.bin", out)

    def test_not_a_chunk_or_other_domain_goes_straight_on(self):
        self.write_config("A")
        self.enqueue("A", b"Subject: plain mail\nX-MPC-Malware: forged\n\nhello\n")
        self.enqueue("A", chunk(1, self.names["A"]), recipients=("carol@elsewhere.test",))
        outs = self.outputs("A", 2)
        self.assertEqual(outs[0][1], b"Subject: plain mail\n\nhello\n", "forged header removed, nothing added")
        self.assertNotIn(b"X-MPC-Malware", outs[1][1])

    def test_refuses_requests_from_unknown_addresses(self):
        d = self.start("B")
        d.config.domains["blue.mpc"]["peer_address"] = "10.9.9.9"
        with socket.create_connection(("127.0.0.1", self.ports["B"])) as s:
            s.sendall(json.dumps({"op": "have", "domain": "blue.mpc", "id": ID}).encode() + b"\n")
            self.assertEqual(s.makefile("rb").readline(), b"", "connection closed without an answer")


if __name__ == "__main__":
    unittest.main()
