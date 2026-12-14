"""Verify an archived three-guest paced run against the registered binary hashes and duration."""
import argparse
import hashlib
import json
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify(trial, seconds, seed, api_sha256, cli_sha256):
    def load(name):
        return json.loads((trial / name).read_bytes())

    workload = load("workload-results.json")
    passed = load("PASS.json")
    hosts = load("environment.json")
    events = load("control-events.json")
    require(passed["passed"] is True and passed["api_sha256"] == api_sha256, "harness or API identity differs")
    require(workload["lifecycle_enabled"] and workload["duration_seconds"] == seconds
            and workload["base_seed"] == seed and workload["concurrency_per_service"] == 1,
            "workload differs from the registration")
    require(len({hosts[role]["boot_id"] for role in ("authority", "first", "second")}) == 3,
            "expected distinct guest boots")
    reports = {}
    for index, role in enumerate(("first", "second")):
        binaries = hosts[role]["executables"]
        require(binaries["/bin/citadel-api"] == api_sha256 and binaries["/bin/citadel"] == cli_sha256,
                f"{role} guest binaries differ")
        summary = workload["summaries"][role]
        for suffix in ("requests.jsonl", "resources.jsonl", "summary.json"):
            name = f"{role}.{suffix}"
            with (trial / name).open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            require(digest == workload["raw_sha256"][name], f"{name} digest differs")
            if suffix == "requests.jsonl":
                require(summary["raw_sha256"] == digest, f"{role} request digest differs")
        require(summary == load(f"{role}.summary.json") and summary["seed"] == seed + index,
                f"{role} summary or seed differs")
        start, end = summary["start_monotonic_ns"], summary["end_monotonic_ns"]
        require(end - start >= seconds * 10**9 and summary["correctness_passed"]
                and not summary["sampling_errors"] and summary["outstanding"] == 0,
                f"{role} duration or completion failed")
        last = start
        sequence = -1
        previous_operation = None
        gap = reads = denials = count = 0
        with (trial / f"{role}.requests.jsonl").open() as raw:
            for line in raw:
                row = json.loads(line)
                at = row["start_monotonic_ns"]
                expected_sequence = sequence if previous_operation == "encrypt" else sequence + 1
                slot = expected_sequence % 10
                if previous_operation == "encrypt":
                    operation = "new-decrypt"
                elif slot < 6:
                    operation = "stored-decrypt"
                elif slot < 8:
                    operation = "encrypt"
                else:
                    operation = "denied-decrypt"
                require(last <= at <= row["end_monotonic_ns"] <= end
                        and row["sequence"] == expected_sequence and row["worker"] == 0
                        and row["operation"] == operation,
                        f"{role} request sequence or clock differs at {count}")
                sequence, previous_operation = row["sequence"], row["operation"]
                require(row["verified"] and row["status"] == row["expected_status"]
                        and row["transport_error"] is None, f"{role} request {count} failed")
                if row["operation"] in ("stored-decrypt", "new-decrypt"):
                    require(row["status"] == 200 and row["exact"] is True, f"{role} plaintext mismatch")
                    reads += 1
                if row["operation"] == "denied-decrypt":
                    require(row["status"] in (400, 401) and row["exact"] is False, f"{role} denial mismatch")
                    denials += 1
                gap = max(gap, at - last)
                last = at
                count += 1
        gap_seconds = max(gap, end - last) / 10**9
        require(previous_operation != "encrypt" and reads and denials and count == summary["completed"] == summary["verified"],
                f"{role} verified counts differ")
        require(summary["paced"]["pause_seconds"] == 8 and gap_seconds <= 60
                and gap_seconds == summary["paced"]["maximum_gap_seconds"], f"{role} pacing gap")
        restores = [e["result"] for e in events if e["event"] == "offline-backup-restore" and e["role"] == role]
        require(len(restores) == 1 and restores[0]["restore_returncode"] == 0 and
                [(r["status"], r["exact"]) for r in restores[0]["checks"]] == [(200, True)] * 2 + [(401, False)] * 2,
                f"{role} restored plaintext or withdrawal mismatch")
        recovery_seconds = (restores[0]["guest_end_ns"] - restores[0]["guest_start_ns"]) / 10**9
        require(recovery_seconds > 0, f"{role} restore clock invalid")
        reports[role] = dict(requests=count, exact_reads=reads, denials=denials, max_gap_seconds=gap_seconds,
                             restore_and_readback_seconds=recovery_seconds)
    return dict(result="PASS", seconds=seconds, seed=seed, api_sha256=api_sha256, cli_sha256=cli_sha256,
                services=reports)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trial", type=Path)
    parser.add_argument("--seconds", required=True, type=int, choices=(180, 3600, 86400, 259200))
    parser.add_argument("--seed", required=True, type=int)
    parser.add_argument("--api-sha256", required=True)
    parser.add_argument("--cli-sha256", required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.trial, args.seconds, args.seed, args.api_sha256, args.cli_sha256), indent=2))
