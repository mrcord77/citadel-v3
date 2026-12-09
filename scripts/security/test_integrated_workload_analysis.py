"""Protect the workload decision against successful HTTP errors and missing controls."""
import json
from pathlib import Path
import tempfile
import unittest

import analyze_integrated_workload as analysis


def confirmation():
    replicas = [dict(name=role, guest_start_ns=1, guest_end_ns=100_000_000,
                     resource_changes={}, guest_elapsed_seconds=.1,
                     guest_completed_per_second=30, correctness_passed=True,
                     preflight=[dict(verified=True)], sampling_errors=[])
                for role in ("first", "second")]
    events = []
    for role in ("first", "second"):
        controls = {
            "rotate-under-load": dict(status=200, version_before=1, version_after=2),
            "backup-under-load": dict(returncode=0, bytes=100),
            "rotated-roundtrip-under-load": dict(status=200, exact=True),
            "revoke-verified-under-load": dict(status=401, exact=False),
        }
        if role == "first":
            controls["revoke-under-load"] = dict(status=200)
        for name, result in controls.items():
            result.update(guest_start_ns=40_000_000, guest_end_ns=60_000_000)
            events.append(dict(event=name, role=role, host_start_ns=20, host_end_ns=30, result=result))
        checks = [dict(status=200, exact=True)] * 2 + [dict(status=401, exact=False)] * 2
        events.append(dict(event="offline-backup-restore", role=role, host_start_ns=101,
                           host_end_ns=110, result=dict(restore_returncode=0, checks=checks,
                                                       guest_start_ns=101_000_000)))
    definition = dict(id="confirmation", confirmation=True, replicas=replicas,
                      control_events=events, host_elapsed_ns=1_000_000_000,
                      concurrency_per_service=4, duration_seconds=300,
                      disk_before_bytes=1000, disk_after_bytes=1200)
    rows = [dict(run="confirmation", replica=role, stage="mixed", operation="stored-decrypt",
                 started_ns=start, elapsed_ns=10_000_000, status=200, expected_status=200, correct=True)
            for role in ("first", "second") for start in (10_000_000, 45_000_000, 80_000_000)]
    return definition, rows


class WorkloadAnalysisTests(unittest.TestCase):
    def test_both_denial_classes_and_each_write_readback_are_required(self):
        raw = []
        for operation, alias, status, exact, start in (
                ("stored-decrypt", "reader", 200, True, 1),
                ("encrypt", "admin", 200, False, 10),
                ("new-decrypt", "reader", 200, True, 20),
                ("denied-decrypt", "outsider", 400, False, 30),
                ("denied-decrypt", "warmed", 401, False, 40)):
            raw.append(dict(operation=operation, alias=alias, status=status, expected_status=status,
                            exact=exact, verified=True, worker=0, sequence=1,
                            start_monotonic_ns=start, end_monotonic_ns=start + 5))
        self.assertTrue(analysis.guest_content_checks(raw)["passed"])
        missing_denial = analysis.guest_content_checks(raw[:-1])
        self.assertFalse(missing_denial["passed"])
        self.assertIn("revoked-credential-denial", missing_denial["missing_classes"])
        missing_readback = analysis.guest_content_checks([row for row in raw if row["operation"] != "new-decrypt"])
        self.assertFalse(missing_readback["passed"])
        self.assertEqual(len(missing_readback["unmatched_roundtrips"]), 1)

    def test_controls_need_traffic_before_after_and_valid_results(self):
        definition, rows = confirmation()
        self.assertTrue(analysis.lifecycle_checks(definition, rows)["passed"])
        definition["control_events"] = definition["control_events"][1:]
        self.assertFalse(analysis.lifecycle_checks(definition, rows)["passed"])

    def test_guest_monotonic_clocks_do_not_define_combined_rate(self):
        definition, rows = confirmation()
        definition["confirmation"] = False
        for row in rows:
            if row["replica"] == "second":
                row["started_ns"] += 9_000_000_000
        result = analysis.summarize(rows, {"runs": [definition]})["runs"]["confirmation"]
        self.assertEqual(result["completed_operations_per_second"], 6)
        self.assertEqual(result["authorized_read_latency"]["p95_ms"], 10)

    def test_http_200_with_wrong_plaintext_fails_even_if_worker_claims_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = dict(operation="stored-decrypt", start_monotonic_ns=1,
                       end_monotonic_ns=1_000_001, elapsed_ms=1, status=200,
                       expected_status=200, exact=False, verified=True)
            summary = dict(completed=1, dispatched=1, outstanding=0, elapsed_seconds=1,
                           seconds=1, concurrency=1,
                           correctness_passed=True, preflight=[dict(verified=True)],
                           sampling_errors=[], start_monotonic_ns=0, end_monotonic_ns=2_000_000)
            resource = dict(data_allocated_bytes=1, rss_kib=1, threads=1, fds=1)
            for name, value in (("requests", raw), ("summary", summary), ("resources", resource)):
                (root / name).write_text(json.dumps(value) + "\n")
            replica = dict(name="first", requests="requests", summary="summary", resources="resources",
                           disk_before_bytes=1, disk_after_bytes=1)
            rows = analysis.native_inputs({"runs": [dict(id="test", replicas=[replica],
                                                         duration_seconds=1, concurrency_per_service=1)]}, root)
            self.assertFalse(rows[0]["correct"])


if __name__ == "__main__":
    unittest.main()
