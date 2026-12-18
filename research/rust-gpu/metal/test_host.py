"""Offline checks for the research host. All key bytes are public test vectors."""

import hashlib
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_metal
import host


class PublicFixtureTests(unittest.TestCase):
    def test_largest_study_fixture_is_byte_identical(self):
        # Captured before changing the host's in-memory representation.
        data = host.encode_fixture(*host.public_fixture(), 32768, "f", "c")
        self.assertEqual(len(data), 5243344)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "2934061eb1466b4a95eeeaafe372df7318cdaf9de5f0b3bda70a04475859eed3")

    def test_public_corpus(self):
        corpus = json.loads((host.GOLDEN.parent / "rns-identity-vectors.json").read_bytes())
        self.assertEqual(len(corpus["vectors"]), 131)
        for index, vector in enumerate(corpus["vectors"]):
            with self.subTest(index=index):
                raw = bytes.fromhex(vector["raw"])
                scalar = int.from_bytes(raw[:32], "little")
                self.assertEqual(host.clamp(scalar).to_bytes(32, "little") + raw[32:],
                                 bytes.fromhex(vector["private"]))
                x = host.x25519_pub(scalar)
                ed = host.ed25519_pub(raw[32:])
                self.assertEqual((x + ed).hex(), vector["public"])
                self.assertEqual(host.address(x, ed).hex(), vector["address"])

    def test_pattern_boundaries(self):
        for prefix, postfix in [("", ""), ("f" * 32, "0"), ("g", ""), ("", " a")]:
            with self.assertRaises(ValueError):
                host.pattern(prefix, postfix)
        address = "FAE321C442E3C9BDCD7A3E79D850E03C"
        for cut in range(33):
            mask, pattern = host.pattern(address[:cut], address[cut:])
            self.assertEqual(mask, (0xffffffff,) * 4)
            self.assertEqual(struct.pack(">4I", *pattern), bytes.fromhex(address))
        mask, pattern = host.pattern("F", "c")
        self.assertEqual(mask, (0xf0000000, 0, 0, 0xf))
        self.assertEqual(pattern, (0xf0000000, 0, 0, 0xc))

    def test_reject_changed_golden_file(self):
        with tempfile.TemporaryDirectory() as d:
            other = Path(d) / "golden.json"
            other.write_bytes(host.GOLDEN.read_bytes() + b" ")
            with patch.object(host, "GOLDEN", other), self.assertRaises(ValueError):
                host.public_fixture()


class ReportTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.binary = Path(work.name) / "sample.bin"
        self.manifest = Path(work.name) / "sample.json"
        with redirect_stdout(io.StringIO()):
            host.setup(self.binary, self.manifest, 1, "f", "c")
        self.golden = json.loads(host.GOLDEN.read_bytes())
        words = struct.unpack("<8I", bytes.fromhex(self.golden["x25519_public"]))
        self.debug = "dbg 0 " + " ".join(f"{x:08x}" for x in words) + "\n"
        digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.header = f"launches=4 candidates=4 T=1 G=1 setup={digest}\n"
        self.good = self.header + self.debug + "hitcount 1\nhit 0 0 0\n"

    def check_report(self, text, valid=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr), patch("sys.stdin", io.StringIO(text)):
            status = host.main(["verify", self.manifest, "1"])
        self.assertEqual(status, 0 if valid else 1)
        self.assertEqual(bool(stdout.getvalue()), valid)
        self.assertEqual(bool(stderr.getvalue()), not valid)
        for value in ("do-not-echo", self.golden["x25519_private"], self.golden["ed25519_seed"]):
            self.assertNotIn(value, stdout.getvalue() + stderr.getvalue())

    def test_setup_is_public_and_exclusive(self):
        self.assertEqual(json.loads(self.manifest.read_bytes()), {
            "threads": 1, "prefix": "f", "postfix": "c", "fixture": host.GOLDEN_SHA256,
        })
        binary = self.binary.read_bytes()
        for field in ("x25519_private", "ed25519_seed"):
            self.assertNotIn(bytes.fromhex(self.golden[field]), binary)
        with self.assertRaises(FileExistsError):
            host.setup(self.binary, self.manifest, 1, "e", "")
        self.assertEqual(self.binary.read_bytes(), binary)
        self.check_report(self.good, valid=True)

    def test_reject_old_secret_or_oversized_manifest(self):
        for data in ("do-not-echo 00 1 f c", " " * 513):
            self.manifest.write_text(data)
            self.check_report(self.good)

    def test_reject_mismatched_setup(self):
        settings = json.loads(self.manifest.read_bytes())
        settings["postfix"] = ""
        self.manifest.write_text(json.dumps(settings))
        self.check_report(self.good)

    def test_audit_detects_omitted_hits_and_incorrect_full_buffer(self):
        key = bytes.fromhex(self.golden["x25519_public"])
        digest = hashlib.sha256(key).hexdigest()
        header = self.header.replace("launches=4 candidates=4", "launches=1 candidates=1")
        rows = (header + self.debug + "hitcount 1\nhit 0 0 0\nsnapshot 0 " + digest).splitlines()

        def check(report):
            audit_metal.check_report(report, self.binary.read_bytes(), 1, 1, [key], ["hit 0 0 0"])

        check(rows)
        for bad in (rows[:-1], rows[:-1] + ["snapshot 0 " + "0" * 64],
                    rows[:2] + ["hitcount 0", rows[-1]], rows[:3] + rows[4:],
                    rows[:3] + ["hit 0 0 1", rows[-1]], rows + [rows[-1]]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_reject_incomplete_excess_and_wrong_records(self):
        for report in ("", self.debug, self.header, self.good[len(self.header):],
                       self.good.replace("setup=", "setup=0"),
                       self.good.replace("T=1 G=1", "T=1 G=2"),
                       self.good.replace("candidates=4", "candidates=5"),
                       self.good.replace("launches=4 candidates=4", "launches=4294967296 candidates=4294967296"),
                       self.good.replace("hit 0 0 0", "hit 0 4 0"),
                       self.header + self.debug + "hitcount 0\n", self.good + "do-not-echo\n",
                       self.debug + self.good, self.good.replace("hitcount 1", "hitcount 4097"),
                       self.good.replace("hitcount 1", "hitcount 2") + "hit 0 0 0\n",
                       self.good.replace("hit 0", "hit -1"), self.good.replace("hit 0", "hit 1"),
                       self.good.replace("hit 0 0 0", "hit 0 0 1"),
                       self.good.replace("hit 0 0 0", "hit 0 1 0"),
                       self.good.replace(self.debug, "dbg 0" + " 00000000" * 8 + "\n")):
            with self.subTest(report=report):
                self.check_report(report)


@unittest.skipUnless(os.environ.get("METAL_HOST"), "set METAL_HOST to test the compiled Swift host")
class SwiftInputTests(unittest.TestCase):
    """Invalid inputs must be rejected before device creation, even on a headless runner."""

    def reject(self, *args, reason):
        result = subprocess.run([os.environ["METAL_HOST"], *args], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(reason, result.stderr)

    def test_arguments(self):
        self.reject(reason=b"usage:")
        for args in (("nan", "1"), ("inf", "1"), ("-1", "1"), ("0", "1"),
                     ("1", "0"), ("1", "129"), ("1", "8", "unknown")):
            self.reject("setup", "shader", *args, reason=b"usage:")

    def test_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "fixture"
            sample = host.encode_fixture(*host.public_fixture(), 1, "f", "")
            for broken, reason in [
                (b"", b"public fixture"), (sample[:-len(host.PUBLIC_TAG)], b"public fixture"),
                (sample[:-1], b"public fixture"), (sample[:-9] + host.PUBLIC_TAG, b"length"),
                (b"\xff" * 4 + sample[4:], b"length"), (bytes(4) + sample[4:], b"length"),
                (sample + host.PUBLIC_TAG, b"length"),
            ]:
                file.write_bytes(broken)
                self.reject(file, "shader", "1", "8", reason=reason)


if __name__ == "__main__":
    unittest.main()
