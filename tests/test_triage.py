"""Unit tests for the pure-logic triage modules (no yara/pefile required)."""

import os
import tempfile
import unittest

from triage.hashing import hash_file
from triage.strings import extract_ascii, extract_utf16le
from triage.scoring import compute_score
from triage.ioc import check_iocs


class TestHashing(unittest.TestCase):
    def test_known_sha256(self):
        fd, path = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(b"abc")
            digests = hash_file(path)
            self.assertEqual(
                digests["sha256"],
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            )
        finally:
            os.unlink(path)


class TestStrings(unittest.TestCase):
    def test_ascii(self):
        self.assertIn("hello", extract_ascii(b"\x00\x01hello\x00world", 4))

    def test_utf16(self):
        self.assertIn("RunKey", extract_utf16le("RunKey".encode("utf-16le"), 4))


class TestScoring(unittest.TestCase):
    def test_clean(self):
        score, level, _ = compute_score([], {}, [])
        self.assertEqual((score, level), (0, "CLEAN"))

    def test_high_severity_rule(self):
        score, _, _ = compute_score([{"rule": "x", "severity": "HIGH"}], {}, [])
        self.assertEqual(score, 40)

    def test_ioc_hit_pushes_up(self):
        score, _, _ = compute_score([], {}, [{"type": "hash"}])
        self.assertGreaterEqual(score, 50)


class TestIOC(unittest.TestCase):
    def test_string_hit(self):
        identity = {"hashes": {"sha256": "x", "md5": "y"}}
        strings_res = {"ascii": ["foo evil-marker bar"], "utf16le": []}
        iocs = {"hashes": {}, "strings": ["evil-marker"], "ips": []}
        hits = check_iocs(identity, strings_res, iocs)
        self.assertTrue(any(h["indicator"] == "evil-marker" for h in hits))


if __name__ == "__main__":
    unittest.main()
