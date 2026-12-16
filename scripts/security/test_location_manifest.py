import copy
import unittest
from location_manifest import REQUIRED, validate, unique_object


class ResidencyTests(unittest.TestCase):
    def setUp(self):
        self.manifest = dict(version=1, allowed_locations=["lab-a", "lab-b"],
                             resources={role: [dict(id=role, location="lab-a")] for role in REQUIRED})

    def test_malformed_and_ambiguous_input(self):
        for version in (True, 1.0, "1", None):
            with self.assertRaises(ValueError):
                validate(dict(self.manifest, version=version), dict(deployment_location="lab-a"), "lab-a")
        with self.assertRaises(ValueError):
            validate(self.manifest, [], "lab-a")
        with self.assertRaises(ValueError):
            unique_object([("location", "lab-a"), ("location", "lab-b")])

    def test_primary_and_authorized_fallback(self):
        for location in ("lab-a", "lab-b"):
            self.assertEqual(validate(self.manifest, dict(deployment_location=location), location)["resources"], 6)

    def test_each_resource_must_remain_in_allowed_region(self):
        for role in REQUIRED:
            manifest = copy.deepcopy(self.manifest)
            manifest["resources"][role][0]["location"] = "elsewhere"
            with self.subTest(role=role), self.assertRaises(ValueError):
                validate(manifest, dict(deployment_location="lab-a"), "lab-a")

    def test_inventory_omission_and_wrong_deployment_refused(self):
        for role in REQUIRED:
            manifest = copy.deepcopy(self.manifest)
            del manifest["resources"][role]
            with self.subTest(role=role), self.assertRaises(ValueError):
                validate(manifest, dict(deployment_location="lab-a"), "lab-a")
        with self.assertRaises(ValueError):
            validate(self.manifest, dict(deployment_location="lab-a"), "lab-b")
        with self.assertRaises(ValueError):
            validate(self.manifest, dict(deployment_location="elsewhere"), "elsewhere")


if __name__ == "__main__":
    unittest.main()
