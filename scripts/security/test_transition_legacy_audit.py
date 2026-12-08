"""Run with CITADEL_CLI pointing at the candidate binary."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from transition_legacy_audit import GENESIS, LOG, digest, transition, verify


class TransitionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name) / "data"
        self.store = Path(temp.name) / "store"
        self.data.mkdir()
        self.store.mkdir()
        self.cli = Path(os.environ["CITADEL_CLI"]).resolve()

    def line(self, sequence, previous):
        return (json.dumps(dict(timestamp="2026-12-07T00:00:00Z", actor="fixture",
                                success=True, action="KeyActivated", sequence=sequence,
                                prev_hash=previous)) + "\n").encode()

    def test_archive_and_retry_after_publication(self):
        first = self.line(0, GENESIS)
        second = self.line(1, hashlib.sha256(first[:-1]).hexdigest())
        original = first + second + first
        path = self.data / LOG
        path.write_bytes(original)
        expected = digest(path)
        result = transition(self.data, self.store, expected, self.cli)
        self.assertEqual((self.store / expected / LOG).read_bytes(), original)
        manifest = self.store / expected / "manifest.json"
        self.assertEqual(digest(manifest), result["manifest_sha256"])
        self.assertEqual([(s["first_line"], s["last_line"]) for s in
                          json.loads(manifest.read_bytes())["segments"]], [(1, 2), (3, 3)])
        marker = json.loads(path.read_bytes())["action"]["LegacyAuditTransition"]
        self.assertEqual(marker, result)
        verify(self.cli, self.data)
        with self.assertRaises(ValueError):
            transition(self.data, self.store, expected, self.cli)
        path.write_bytes(original)  # restart from the point just before atomic replacement
        self.assertEqual(transition(self.data, self.store, expected, self.cli), result)
        path.write_bytes(original)
        manifest.write_text("{}")
        with self.assertRaises(ValueError):
            transition(self.data, self.store, expected, self.cli)
        self.assertEqual(path.read_bytes(), original)

    def test_rejections_leave_original_intact(self):
        first = self.line(0, GENESIS)
        for raw in (b"", first, first + first[:-1], first + first + b"bad\n",
                    first + self.line(1, "0" * 64) + first,
                    first + self.line(7, GENESIS) + first):
            with self.subTest(raw=raw):
                path = self.data / LOG
                path.write_bytes(raw)
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    transition(self.data, self.store, digest(path), self.cli)
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(list(self.store.iterdir()), [])
        path.write_bytes(first + first)
        with self.assertRaises(ValueError):
            transition(self.data, self.store, "f" * 64, self.cli)
        self.assertEqual(path.read_bytes(), first + first)


if __name__ == "__main__":
    unittest.main()
