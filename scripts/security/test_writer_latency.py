"""Regressions for evidence that could falsely endorse revocation under load."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from analyze_writer_latency import analyze, summarize_directory

API = "a" * 64
CLI = "b" * 64
DIGEST = "c" * 64


def write(path, value):
    path.write_text(json.dumps(value))


def replace_trials(folder, trials):
    write(folder / "writer-trials.json", trials)
    events = json.loads((folder / "writer-events.json").read_bytes())[:1]
    for trial in trials:
        events.extend([trial["revoke"], *trial["prevalidate"].values(),
                       *trial["post_ack_probe"].values(), *trial["survivor"].values()])
    write(folder / "writer-events.json", events)


def fixture(root, label, first_writer):
    folder = root / label
    folder.mkdir()
    manifest = dict(files={"bin/citadel-api": API, "bin/citadel": CLI}, kernel_sha256="kernel", base_initrd_sha256="initrd", host_runner_sha256="runner",
                    virtualization=dict(acceleration="kvm", network="tap"))
    env = {role: dict(boot_id=label + role, kernel="linux") for role in ("authority", "first", "second")}
    for role in ("first", "second"):
        env[role]["executables"] = {"/bin/citadel-api": API, "/bin/citadel": CLI}
    write(folder / "input-manifest.json", manifest)
    write(folder / "environment.json", env)
    write(folder / "infrastructure-pass.json", {"passed": True})
    result = dict(passed=True, host_measurement_sha256="e" * 64, duration_seconds=480, concurrency_per_service=4, base_seed=90701,
                  host_load_start_ns=0, host_load_end_ns=490 * 10**9, raw_sha256={}, requested_trials=32,
                  warmup_seconds=20, trial_spacing_seconds=10, first_writer=("first","second")[first_writer])
    for i, role in enumerate(("first", "second")):
        raw = []
        for second in range(480):
            base = (second + 1) * 10**9
            cases = [("stored-decrypt", "reader", 200), ("encrypt", "reader", 200),
                     ("new-decrypt", "reader", 200), ("denied-decrypt", "outsider", 400),
                     ("denied-decrypt", "warmed", 401)]
            for offset, (operation, alias, status) in enumerate(cases):
                start = base + offset * 10**6
                duration_ns = 100 * 10**6 if operation == "stored-decrypt" else 1000
                raw.append(dict(operation=operation, alias=alias, status=status, expected_status=status,
                                verified=True, exact=status == 200, worker=0, sequence=second,
                                start_monotonic_ns=start, end_monotonic_ns=start + duration_ns, elapsed_ms=duration_ns / 1e6))
        summary = dict(completed=len(raw), dispatched=len(raw), verified=len(raw), outstanding=0,
                       seconds=480, concurrency=4, seed=90701 + i, correctness_passed=True,
                       sampling_errors=[], preflight=[{"verified": True}],
                       start_monotonic_ns=10**9, end_monotonic_ns=481 * 10**9)
        (folder / f"{role}.requests.jsonl").write_text("\n".join(json.dumps(row) for row in raw))
        write(folder / f"{role}.summary.json", summary)
        (folder / f"{role}.resources.jsonl").write_text('{"rss_kib":1}\n')
        for suffix in ("requests.jsonl", "summary.json", "resources.jsonl"):
            path = folder / f"{role}.{suffix}"
            result["raw_sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    write(folder / "writer-results.json", result)
    trials = []
    for index in range(32):
        base = (22 + index * 10) * 10**9
        identity = dict(index=index, alias=f"writer-target-{index:04d}",
                        key_id="ck_" + hashlib.sha256(f"{label}-{index}".encode()).hexdigest()[:16], record_index=index)
        def event(role, offset, status, exact):
            start = base + offset * 10**6
            reply = dict(identity, status=status, exact=exact, plaintext_returned=exact,
                         expected_plaintext_sha256=DIGEST, plaintext_sha256=DIGEST if exact else None,
                         start_monotonic_ns=start + 10**9, end_monotonic_ns=start + 10**9 + 1000,
                         elapsed_ms=.001)
            return dict(event="probe", role=role, trial=index, host_start_ns=start, host_end_ns=start + 2000, result=reply,
                        started_utc="2026-12-09T21:00:00+00:00", finished_utc="2026-12-09T21:00:01+00:00")
        writer = ("first", "second")[(first_writer + index) % 2]
        revoke = event(writer, 2, 200, False)
        revoke["result"].update(acknowledged=True, response_status="revoked", response_key_id=identity["key_id"])
        trials.append(dict(index=index, writer_role=writer,
                           prevalidate={r:event(r,0,200,True) for r in ("first","second")},
                           revoke=revoke,
                           post_ack_probe={r:event(r,4,401,False) for r in ("first","second")},
                           survivor={r:event(r,6,200,True) for r in ("first","second")}))
    for trial in trials:
        for event in trial["survivor"].values():
            event["result"]["alias"] = "reader"
    write(folder / "writer-trials.json", trials)
    events = [dict(event="prepare", result=dict(complete=True,count=32,credentials=[
        {k:trial["revoke"]["result"][k] for k in ("index","alias","key_id")} for trial in trials]))]
    for trial in trials:
        events.extend([trial["revoke"], *trial["prevalidate"].values(),
                       *trial["post_ack_probe"].values(), *trial["survivor"].values()])
    write(folder / "writer-events.json", events)
    return folder


class WriterEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.first = fixture(self.root, "first-run", 0)
        self.second = fixture(self.root, "second-run", 1)

    def test_complete_evidence_has_clock_local_distributions(self):
        report = analyze([self.first, self.second], API, CLI)
        self.assertTrue(report["functional_passed"])
        self.assertTrue(report["local_budget_passed"])
        result = report["sessions"]["first-run"]
        self.assertEqual(result["admin_http"]["count"], 32)
        self.assertEqual(result["admin_http"]["p95_ms"], .001)
        self.assertAlmostEqual(result["host_ack_to_both_denials"]["p95_ms"], 2)

    def test_plaintext_alias_reuse_and_pre_ack_probe_each_reject(self):
        path = self.first / "writer-trials.json"
        original = json.loads(path.read_bytes())
        for damage in ("plaintext", "identity", "order", "digest", "survivor-alias"):
            trials = copy.deepcopy(original)
            if damage == "plaintext":
                trials[0]["post_ack_probe"]["second"]["result"]["plaintext_returned"] = True
            elif damage == "identity":
                trials[1]["revoke"]["result"]["key_id"] = trials[0]["revoke"]["result"]["key_id"]
            elif damage == "order":
                trials[0]["post_ack_probe"]["first"]["host_start_ns"] = trials[0]["revoke"]["host_start_ns"]
            elif damage == "survivor-alias":
                trials[0]["survivor"]["second"]["result"]["alias"] = "writer-target-0000"
            else:
                trials[0]["prevalidate"]["second"]["result"]["plaintext_sha256"] = "d" * 64
            replace_trials(self.first, trials)
            with self.subTest(damage=damage), self.assertRaises(ValueError):
                summarize_directory(self.first, API, CLI)
        replace_trials(self.first, original)

    def test_idle_probe_and_writer_gaps_reject_despite_traffic_before_and_after(self):
        trial_path = self.first / "writer-trials.json"
        original_trials = json.loads(trial_path.read_bytes())
        request_path = self.first / "first.requests.jsonl"
        original_raw = [json.loads(line) for line in request_path.read_bytes().splitlines()]
        for phase, description in (("post_ack_probe", "probe"), ("revoke", "admin acknowledgement")):
            trials = copy.deepcopy(original_trials)
            event = trials[0][phase]["first"] if phase == "post_ack_probe" else trials[0][phase]
            for field in ("host_start_ns", "host_end_ns"):
                event[field] += 500000
            for field in ("start_monotonic_ns", "end_monotonic_ns"):
                event["result"][field] += 500000
            replace_trials(self.first, trials)
            guest_start = event["result"]["start_monotonic_ns"]
            guest_end = event["result"]["end_monotonic_ns"]
            raw = copy.deepcopy(original_raw)
            for row in raw:
                if (row["operation"] == "stored-decrypt"
                        and row["start_monotonic_ns"] < guest_end
                        and row["end_monotonic_ns"] > guest_start):
                    row["end_monotonic_ns"] = row["start_monotonic_ns"] + 1000
                    row["elapsed_ms"] = .001
            if phase == "revoke":
                for row in raw:
                    if (row["alias"] == "warmed" and row["operation"] == "denied-decrypt"
                            and guest_end < row["start_monotonic_ns"] < guest_end + 2 * 10**6):
                        row["end_monotonic_ns"] = row["start_monotonic_ns"] + 10 * 10**6
                        row["elapsed_ms"] = 10
            self.assertTrue(any(row["end_monotonic_ns"] < guest_start for row in raw))
            self.assertTrue(any(row["start_monotonic_ns"] > guest_end for row in raw))
            self.assertFalse(any(row["start_monotonic_ns"] < guest_end
                                 and row["end_monotonic_ns"] > guest_start for row in raw))
            request_path.write_text("\n".join(json.dumps(row) for row in raw))
            result = json.loads((self.first / "writer-results.json").read_bytes())
            result["raw_sha256"][request_path.name] = hashlib.sha256(request_path.read_bytes()).hexdigest()
            write(self.first / "writer-results.json", result)
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "overlapped " + description):
                summarize_directory(self.first, API, CLI)

    def test_slow_correct_acknowledgements_fail_only_the_latency_budget(self):
        path = self.first / "writer-trials.json"
        trials = json.loads(path.read_bytes())
        for trial in trials[:2]:
            ack = trial["revoke"]
            ack["host_end_ns"] += 3 * 10**9
            ack["result"]["end_monotonic_ns"] += 3 * 10**9
            ack["result"]["elapsed_ms"] += 3000
            for phase in ("post_ack_probe", "survivor"):
                for event in trial[phase].values():
                    event["host_start_ns"] += 3 * 10**9
                    event["host_end_ns"] += 3 * 10**9
                    event["result"]["start_monotonic_ns"] += 3 * 10**9
                    event["result"]["end_monotonic_ns"] += 3 * 10**9
        replace_trials(self.first, trials)
        report = summarize_directory(self.first, API, CLI)
        self.assertTrue(report["functional_passed"])
        self.assertFalse(report["local_budget_passed"])
        self.assertFalse(report["budget_checks"]["admin_p95"])
        self.assertAlmostEqual(report["admin_http"]["p95_ms"], 3000.001)

    def test_background_503_preserves_control_measurements_and_fails_campaign(self):
        request_path = self.first / "first.requests.jsonl"
        raw = [json.loads(line) for line in request_path.read_bytes().splitlines()]
        failed = next(row for row in raw if row["operation"] == "stored-decrypt" and row["sequence"] == 1)
        failed.update(status=503, verified=False, exact=False)
        request_path.write_text("\n".join(json.dumps(row) for row in raw))
        summary_path = self.first / "first.summary.json"
        summary = json.loads(summary_path.read_bytes())
        summary["verified"] -= 1
        summary["correctness_passed"] = False
        write(summary_path, summary)
        result_path = self.first / "writer-results.json"
        result = json.loads(result_path.read_bytes())
        result.update(passed=False, error_type="RuntimeError")
        for path in (request_path, summary_path):
            result["raw_sha256"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        write(result_path, result)
        report = analyze([self.first, self.second], API, CLI)
        self.assertFalse(report["functional_passed"])
        self.assertFalse(report["overall_passed"])
        self.assertFalse(report["background_workload_passed"])
        self.assertTrue(report["evidence_integrity_passed"])
        self.assertTrue(report["control_passed"])
        self.assertTrue(report["local_budget_passed"])
        self.assertEqual(report["failure_count"], 1)
        measured = report["sessions"]["first-run"]
        self.assertEqual(measured["admin_http"]["count"], 32)
        self.assertEqual(measured["host_ack_to_both_denials"]["count"], 32)
        self.assertFalse(measured["host_campaign_passed"])
        failure = measured["background_workload"]["first"]["failed_requests"][0]
        self.assertEqual(failure["status"], 503)
        self.assertEqual(failure["expected_status"], 200)
        self.assertEqual(failure["operation"], "stored-decrypt")
        self.assertEqual(measured["background_workload"]["second"]["failed_request_count"], 0)

    def test_missing_raw_rows_or_reused_guest_cannot_pass(self):
        path = self.first / "first.requests.jsonl"
        path.write_bytes(path.read_bytes().split(b"\n", 1)[1])
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            summarize_directory(self.first, API, CLI)
        self.first = fixture(self.root, "fresh-run", 0)
        env = json.loads((self.second / "environment.json").read_bytes())
        env["authority"]["boot_id"] = "fresh-runauthority"
        write(self.second / "environment.json", env)
        with self.assertRaisesRegex(ValueError, "boot reused"):
            analyze([self.first, self.second], API, CLI)


if __name__ == "__main__":
    unittest.main()
