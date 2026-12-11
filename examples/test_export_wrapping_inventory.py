"""Public dependency metadata must be complete before an inventory is exported."""
import json
from pathlib import Path
import tempfile
import unittest

from export_wrapping_inventory import export


class WrappingReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.parent = "1" * 32
        self.child = "2" * 32
        self.path = self.directory / (self.child + ".json")

    def write(self, versions):
        self.path.write_text(json.dumps(dict(id=self.child, versions=versions)))

    def version(self, number=1):
        return dict(version=number, secret_key_hex="ckw:00",
                    wrapping_key_id=self.parent, wrapping_key_version=number)

    def test_historical_parent_versions_are_preserved_without_writes(self):
        self.write([self.version(1), self.version(2)])
        before = self.path.read_bytes()
        rows = export(self.directory)
        self.assertEqual([(row["version"], row["wrapping_key_id"], row["wrapping_key_version"])
                          for row in rows], [(1, self.parent, 1), (2, self.parent, 2)])
        self.assertEqual(self.path.read_bytes(), before)

    def test_missing_version_is_rejected_without_writes(self):
        version = self.version()
        del version["wrapping_key_version"]
        self.write([version])
        before = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "invalid wrapping parent"):
            export(self.directory)
        self.assertEqual(self.path.read_bytes(), before)

    def test_parent_identity_must_be_canonical(self):
        for parent in (None, "", "unknown", "A" * 32, 1, [], {}):
            with self.subTest(parent=parent):
                version = self.version()
                version["wrapping_key_id"] = parent
                self.write([version])
                with self.assertRaisesRegex(ValueError, "invalid wrapping parent"):
                    export(self.directory)

    def test_parent_version_must_be_a_positive_u32(self):
        for number in (None, True, False, 0, -1, 2**32, "1", 1.0):
            with self.subTest(number=number):
                version = self.version()
                version["wrapping_key_version"] = number
                self.write([version])
                with self.assertRaisesRegex(ValueError, "invalid wrapping parent"):
                    export(self.directory)

    def test_dual_custody_has_the_same_parent_validation(self):
        version = self.version()
        version["secret_key_hex"] = dict(
            xwing_version="xwing-" + "0" * 64,
            hqc_version="hqc-1-v5.1-" + "1" * 64,
            packet_hex="00" * (1120 + 4433 + 60),
            payload_hex="00" * 28,
        )
        self.write([version])
        self.assertEqual(export(self.directory)[0]["mode"], "dual-parent")
        del version["wrapping_key_version"]
        self.write([version])
        with self.assertRaisesRegex(ValueError, "invalid wrapping parent"):
            export(self.directory)

    def test_master_wrapped_and_destroyed_versions_remain_supported(self):
        self.write([dict(version=1, secret_key_hex="enc:00"),
                    dict(version=2, secret_key_hex="DESTROYED")])
        self.assertEqual([row["mode"] for row in export(self.directory)], ["master", "destroyed"])


if __name__ == "__main__":
    unittest.main()
