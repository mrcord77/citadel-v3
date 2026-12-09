import json
from pathlib import Path
import tempfile
import unittest

from compare_authority_reads import compare_pair, rpc_delta


class AuthorityReadComparisonTests(unittest.TestCase):
    def test_two_clients_contribute_only_during_the_measurement(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            for guest, start, end in (("first", 42, 54), ("second", 1000, 1021)):
                for phase, calls in (("before", start), ("after", end)):
                    (folder / f"{guest}.nfs-{phase}.json").write_text(json.dumps(
                        {"returncode": 0, "stdout": f"rpc {calls} 1 0\n"}))
            self.assertEqual(rpc_delta(folder), (33, 0))
            (folder / "second.nfs-after.json").write_text(json.dumps(
                {"returncode": 0, "stdout": "rpc 1 0 0\n"}))
            with self.assertRaises(ValueError):
                rpc_delta(folder)

    def test_fewer_rpc_calls_cannot_hide_incorrect_or_slower_reads(self):
        baseline = dict(rpc_per_verified=100, saved_p95_ms=1000,
                        requests_per_second=10, correct=True)
        candidate = dict(baseline, rpc_per_verified=80)
        self.assertTrue(compare_pair(baseline, candidate)["passed"])
        for change in (dict(correct=False), dict(saved_p95_ms=1200),
                       dict(requests_per_second=9), dict(rpc_per_verified=94)):
            self.assertFalse(compare_pair(baseline, {**candidate, **change})["passed"])


if __name__ == "__main__":
    unittest.main()
