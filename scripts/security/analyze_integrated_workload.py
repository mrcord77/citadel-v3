"""Summarize retained A6 observations without combining unrelated guest clocks."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import statistics


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def distribution(values):
    if not values:
        return None
    return {
        "count": len(values),
        "p50_ms": percentile(values, 0.50) / 1e6,
        "p95_ms": percentile(values, 0.95) / 1e6,
        "p99_ms": percentile(values, 0.99) / 1e6,
        "max_ms": max(values) / 1e6,
    }


def request_stage(run, role, started, ended):
    events = [row for row in run.get("control_events", [])
              if row["role"] == role and row["event"].endswith("under-load")
              and "guest_start_ns" in row["result"] and "guest_end_ns" in row["result"]]
    if not events:
        return "mixed"
    overlapping = [row["event"] for row in events
                   if started < row["result"]["guest_end_ns"] and ended > row["result"]["guest_start_ns"]]
    if overlapping:
        return "during-" + "+".join(overlapping)
    preceding = [row for row in events if row["result"]["guest_end_ns"] <= started]
    if preceding:
        latest = max(preceding, key=lambda row: row["result"]["guest_end_ns"])
        return "after-" + latest["event"]
    return "before-lifecycle"


def guest_content_checks(raw):
    coverage = Counter()
    pairs = defaultdict(list)
    for row in raw:
        valid = row["verified"] is True and row["status"] == row["expected_status"]
        operation = row["operation"]
        if valid and row["status"] == 200:
            if operation == "encrypt" or row["exact"] is True:
                coverage[operation] += 1
        if valid and operation == "denied-decrypt" and row["exact"] is False:
            if row["alias"] == "outsider" and row["status"] == 400:
                coverage["wrong-domain-denial"] += 1
            if row["alias"] == "warmed" and row["status"] == 401:
                coverage["revoked-credential-denial"] += 1
        if operation in ("encrypt", "new-decrypt"):
            pairs[(row["worker"], row["sequence"])].append(row)
    required = ("stored-decrypt", "encrypt", "new-decrypt",
                "wrong-domain-denial", "revoked-credential-denial")
    missing = [name for name in required if not coverage[name]]
    unmatched = []
    for (worker, sequence), group in sorted(pairs.items()):
        encrypts = [row for row in group if row["operation"] == "encrypt"]
        decrypts = [row for row in group if row["operation"] == "new-decrypt"]
        paired = (len(encrypts) == len(decrypts) == 1
                  and encrypts[0]["verified"] is True and encrypts[0]["status"] == 200
                  and decrypts[0]["verified"] is True and decrypts[0]["status"] == 200
                  and decrypts[0]["exact"] is True
                  and decrypts[0]["start_monotonic_ns"] >= encrypts[0]["end_monotonic_ns"])
        if not paired:
            unmatched.append(dict(worker=worker, sequence=sequence,
                                  encrypts=len(encrypts), decrypts=len(decrypts)))
    return dict(passed=not missing and not unmatched, coverage=dict(coverage),
                missing_classes=missing, roundtrip_pairs=len(pairs), unmatched_roundtrips=unmatched)


def native_inputs(metadata, base):
    """Load guest logs using a host-timed manifest for each simultaneous run."""
    rows = []
    for run in metadata["runs"]:
        disk_before = 0
        disk_after = 0
        for replica in run["replicas"]:
            request_path = base / replica["requests"]
            summary_path = base / replica["summary"]
            summary = json.loads(summary_path.read_text())
            raw = [json.loads(line) for line in request_path.read_text().splitlines() if line.strip()]
            if len(raw) != summary["completed"]:
                raise ValueError("retained row count does not match guest completion count")
            if summary["dispatched"] != summary["completed"] or summary["outstanding"]:
                raise ValueError("unfinished requests remain in the workload")
            if summary["elapsed_seconds"] <= 0:
                raise ValueError("invalid guest measurement duration")
            if (summary["seconds"] != run["duration_seconds"]
                    or summary["concurrency"] != run["concurrency_per_service"]
                    or summary["elapsed_seconds"] < summary["seconds"]):
                raise ValueError("guest measurement budget differs from the declared run")
            resources = [json.loads(line) for line in (base / replica["resources"]).read_text().splitlines() if line.strip()]
            if not resources:
                raise ValueError("missing resource observations")
            disk_before += replica["disk_before_bytes"]
            disk_after += replica["disk_after_bytes"]
            replica["resource_changes"] = {
                "samples": len(resources),
                "rss_kib_initial": resources[0]["rss_kib"],
                "rss_kib_final": resources[-1]["rss_kib"],
                "rss_kib_max": max(row["rss_kib"] for row in resources),
                "threads_max": max(row["threads"] for row in resources),
                "fds_max": max(row["fds"] for row in resources),
                "data_allocated_growth_bytes": resources[-1]["data_allocated_bytes"] - resources[0]["data_allocated_bytes"],
            }
            replica["correctness_passed"] = (summary["correctness_passed"] is True
                                             and bool(summary["preflight"])
                                             and all(row["verified"] is True for row in summary["preflight"])
                                             and not summary["sampling_errors"])
            replica["preflight"] = summary["preflight"]
            replica["sampling_errors"] = summary["sampling_errors"]
            replica["content_checks"] = guest_content_checks(raw)
            replica["correctness_passed"] = replica["correctness_passed"] and replica["content_checks"]["passed"]
            replica["guest_elapsed_seconds"] = summary["elapsed_seconds"]
            replica["guest_completed_per_second"] = len(raw) / summary["elapsed_seconds"]
            replica["guest_start_ns"] = summary["start_monotonic_ns"]
            replica["guest_end_ns"] = summary["end_monotonic_ns"]
            for raw_row in raw:
                elapsed = raw_row["end_monotonic_ns"] - raw_row["start_monotonic_ns"]
                if elapsed < 0 or abs(elapsed / 1e6 - raw_row["elapsed_ms"]) > 1e-6:
                    raise ValueError("inconsistent guest request duration")
                if (raw_row["start_monotonic_ns"] < summary["start_monotonic_ns"]
                        or raw_row["end_monotonic_ns"] > summary["end_monotonic_ns"]):
                    raise ValueError("request lies outside the retained guest measurement window")
                verified = raw_row["verified"] is True
                if raw_row["operation"] in ("stored-decrypt", "new-decrypt"):
                    verified = verified and raw_row["exact"] is True
                rows.append(dict(run=run["id"], replica=replica["name"],
                                 stage=request_stage(run, replica["name"], raw_row["start_monotonic_ns"],
                                                     raw_row["end_monotonic_ns"]), operation=raw_row["operation"],
                                 started_ns=raw_row["start_monotonic_ns"], elapsed_ns=elapsed,
                                 status=raw_row["status"], expected_status=raw_row["expected_status"],
                                 correct=verified))
        run["disk_before_bytes"] = disk_before
        run["disk_after_bytes"] = disk_after
    return rows


def runtime_profile(result, manifest, environment):
    roles = ("authority", "first", "second")
    boots = [environment[role]["boot_id"] for role in roles]
    if any(not boot for boot in boots) or len(set(boots)) != 3:
        raise ValueError("the run must identify three distinct guest boots")
    if len({environment[role]["kernel"] for role in roles}) != 1:
        raise ValueError("guest kernel versions differ")
    expected = {"/bin/" + name: manifest["files"]["bin/" + name]
                for name in ("citadel-api", "citadel")}
    for role in ("first", "second"):
        if environment[role]["executables"] != expected:
            raise ValueError("executing guest hashes differ from the declared inputs")
    virtualization = manifest.get("virtualization", {})
    return dict(kernel_sha256=manifest["kernel_sha256"],
                api_sha256=expected["/bin/citadel-api"], cli_sha256=expected["/bin/citadel"],
                acceleration=virtualization.get("acceleration"), network=virtualization.get("network"),
                base_seed=result["base_seed"], duration_seconds=result["duration_seconds"],
                concurrency_per_service=result["concurrency_per_service"]), boots


def from_directories(pilots, confirmations):
    definitions = []
    hashes = {}
    profiles = set()
    observed_boots = set()
    for directory in pilots + confirmations:
        directory = directory.resolve()
        result_path = directory / "workload-results.json"
        result = json.loads(result_path.read_text())
        hashes[str(result_path)] = hashlib.sha256(result_path.read_bytes()).hexdigest()
        replicas = []
        manifest_path = directory / "input-manifest.json"
        environment_path = directory / "environment.json"
        manifest = json.loads(manifest_path.read_text())
        environment = json.loads(environment_path.read_text())
        profile, boots = runtime_profile(result, manifest, environment)
        if observed_boots.intersection(boots):
            raise ValueError("a guest boot was reused across retained sessions")
        observed_boots.update(boots)
        for path in (manifest_path, environment_path):
            hashes[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        events_path = directory / "control-events.json"
        events = json.loads(events_path.read_text()) if events_path.exists() else []
        if events_path.exists():
            hashes[str(events_path)] = hashlib.sha256(events_path.read_bytes()).hexdigest()
        for role in ("first", "second"):
            for suffix in ("requests.jsonl", "resources.jsonl", "summary.json"):
                path = directory / f"{role}.{suffix}"
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                if digest != result["raw_sha256"][path.name]:
                    raise ValueError(f"retained raw evidence changed: {path}")
                hashes[str(path)] = digest
            replicas.append(dict(name=role, requests=str(directory / f"{role}.requests.jsonl"),
                                 resources=str(directory / f"{role}.resources.jsonl"),
                                 summary=str(directory / f"{role}.summary.json"),
                                 disk_before_bytes=result["disk_before"][role]["/local"]["used"],
                                 disk_after_bytes=result["disk_after"][role]["/local"]["used"]))
        confirmation = directory in [item.resolve() for item in confirmations]
        if confirmation:
            if result["duration_seconds"] != 300 or result["concurrency_per_service"] != 4:
                raise ValueError("confirmation requires the declared 300-second, four-client profile")
            if not profile["network"] or not profile["acceleration"]:
                raise ValueError("confirmation lacks its network or acceleration profile")
            profiles.add(json.dumps(profile, sort_keys=True))
        definitions.append(dict(id=directory.name, confirmation=confirmation,
                                host_elapsed_ns=result["host_load_end_ns"] - result["host_load_start_ns"],
                                duration_seconds=result["duration_seconds"],
                                concurrency_per_service=result["concurrency_per_service"],
                                runtime_profile=profile, boot_ids=boots,
                                replicas=replicas, stage="mixed", control_events=events,
                                disk_observations_before=result["disk_before"],
                                disk_observations_after=result["disk_after"]))
    if len(profiles) > 1:
        raise ValueError("confirmation runtime profiles or measurement budgets differ")
    if len({run["id"] for run in definitions}) != len(definitions):
        raise ValueError("duplicate run directory names")
    return {"runs": definitions}, hashes


def lifecycle_checks(definition, observations):
    if not definition.get("confirmation"):
        return {"required": False, "passed": True, "reason": "pilot"}
    required = [(name, role) for role in ("first", "second")
                for name in ("rotate-under-load", "backup-under-load",
                             "rotated-roundtrip-under-load", "revoke-verified-under-load")]
    required.append(("revoke-under-load", "first"))
    events = {(row["event"], row["role"]): row for row in definition["control_events"]}
    replicas = {row["name"]: row for row in definition["replicas"]}
    checks = []
    for name, role in required:
        event = events.get((name, role))
        if event is None:
            checks.append(dict(event=name, replica=role, passed=False, reason="missing control"))
            continue
        result = event["result"]
        stamp = result.get("guest_end_ns")
        started = result.get("guest_start_ns")
        replica = replicas[role]
        before = sum(row["replica"] == role and row["started_ns"] + row["elapsed_ns"] <= started
                     for row in observations) if started is not None else 0
        after = sum(row["replica"] == role and row["started_ns"] >= stamp
                    for row in observations) if stamp is not None else 0
        overlapping = sum(row["replica"] == role and row["started_ns"] < stamp
                          and row["started_ns"] + row["elapsed_ns"] > started
                          for row in observations) if stamp is not None and started is not None else 0
        live = (stamp is not None and started is not None
                and replica["guest_start_ns"] < started <= stamp < replica["guest_end_ns"])
        if name == "rotate-under-load":
            valid = result.get("status") == 200 and result.get("version_after") == result.get("version_before", -2) + 1
        elif name == "backup-under-load":
            valid = result.get("returncode") == 0 and result.get("bytes", 0) > 0
        elif name == "rotated-roundtrip-under-load":
            valid = result.get("status") == 200 and result.get("exact") is True
        elif name == "revoke-verified-under-load":
            valid = result.get("status") == 401 and result.get("exact") is False
        else:
            valid = result.get("status") == 200
        checks.append(dict(event=name, replica=role, requests_completed_before=before,
                           requests_started_after=after, requests_overlapping_control=overlapping,
                           terminal_inside_guest_window=live,
                           passed=bool(valid and live and before and after)))
    for role, replica in replicas.items():
        event = events.get(("offline-backup-restore", role))
        result = event["result"] if event else {}
        restored = result.get("checks", [])
        valid = (result.get("restore_returncode") == 0 and len(restored) == 4
                 and all(row.get("status") == 200 and row.get("exact") is True for row in restored[:2])
                 and all(row.get("status") == 401 and row.get("exact") is False for row in restored[2:])
                 and result.get("guest_start_ns", 0) > replica["guest_end_ns"])
        checks.append(dict(event="offline-backup-restore", replica=role, passed=valid))
    return {"required": True, "passed": all(row["passed"] for row in checks), "controls": checks}


def summarize(rows, metadata):
    by_run = defaultdict(list)
    for row in rows:
        by_run[row["run"]].append(row)
    definitions = {run["id"]: run for run in metadata["runs"]}
    if set(by_run) != set(definitions):
        raise ValueError("run metadata and retained request rows differ")
    results = {}
    for name, observations in sorted(by_run.items()):
        definition = definitions[name]
        elapsed = int(definition["host_elapsed_ns"])
        if elapsed <= 0:
            raise ValueError("host run interval must be positive")
        cells = defaultdict(list)
        for row in observations:
            cells[(row["replica"], row["stage"], row["operation"], row["status"], row["expected_status"])].append(row)
        grouped = []
        for (replica, stage, operation, status, expected_status), cell in sorted(cells.items()):
            unexpected = sum(not row["correct"] or row["status"] != row["expected_status"] for row in cell)
            grouped.append({
                "replica": replica, "stage": stage, "operation": operation,
                "status": status, "expected_status": expected_status,
                "attempts": len(cell), "unexpected": unexpected,
                "fraction_of_run_requests": len(cell) / len(observations),
                "status_counts": dict(sorted(Counter(str(row["status"]) for row in cell).items())),
                "latency": distribution([row["elapsed_ns"] for row in cell]),
            })
        verified = sum(row["correct"] and row["status"] == row["expected_status"] for row in observations)
        unexpected = len(observations) - verified
        reads = [row for row in observations if row["operation"] in ("read", "stored-decrypt")
                 and row["expected_status"] == 200]
        successful_reads = [row for row in reads if row["correct"] and row["status"] == 200]
        exact_reads = sum(row["correct"] and row["status"] == 200 for row in reads)
        results[name] = {
            "attempts": len(observations), "verified": verified, "unexpected": unexpected,
            "operation_counts": dict(sorted(Counter(row["operation"] for row in observations).items())),
            "host_elapsed_seconds": elapsed / 1e9,
            "concurrency_per_service": definition["concurrency_per_service"],
            "requested_duration_seconds": definition["duration_seconds"],
            "runtime_profile": definition.get("runtime_profile"),
            "boot_ids": definition.get("boot_ids"),
            "completed_operations_per_second": len(observations) * 1e9 / elapsed,
            "verified_operations_per_second": verified * 1e9 / elapsed,
            "exact_reads": exact_reads,
            "exact_reads_per_second": exact_reads * 1e9 / elapsed,
            "authorized_read_latency": distribution([row["elapsed_ns"] for row in successful_reads]),
            "disk_before_bytes": definition["disk_before_bytes"],
            "disk_after_bytes": definition["disk_after_bytes"],
            "disk_growth_bytes": definition["disk_after_bytes"] - definition["disk_before_bytes"],
            "cells": grouped,
            "resources": {replica["name"]: replica["resource_changes"]
                          for replica in definition.get("replicas", [])},
            "guest_windows": {replica["name"]: dict(
                elapsed_seconds=replica["guest_elapsed_seconds"],
                completed_per_second=replica["guest_completed_per_second"])
                for replica in definition.get("replicas", [])},
            "preflight": {replica["name"]: replica["preflight"]
                          for replica in definition.get("replicas", [])},
            "sampling_errors": {replica["name"]: replica["sampling_errors"]
                                 for replica in definition.get("replicas", [])},
            "measured_content_checks": {replica["name"]: replica.get("content_checks")
                                        for replica in definition.get("replicas", [])},
            "management_operations": [dict(event=row["event"], replica=row["role"],
                                            elapsed_ms=(row["host_end_ns"] - row["host_start_ns"]) / 1e6,
                                            result=row["result"])
                                      for row in definition.get("control_events", [])],
            "disk_observations_before": definition.get("disk_observations_before"),
            "disk_observations_after": definition.get("disk_observations_after"),
            "guest_correctness_passed": all(replica["correctness_passed"]
                                            for replica in definition.get("replicas", [])),
            "lifecycle": lifecycle_checks(definition, observations),
        }
    comparison = {
        "runs": len(results),
        "capacity_claim": "Measurements for this workload and host; no production SLO was supplied.",
        "aggregation": "Aggregate rates divide all completed requests by the host-observed launch-to-completion interval. Guest clocks are used only for within-guest durations.",
    }
    confirmations = [results[run["id"]] for run in metadata["runs"] if run.get("confirmation")]
    if confirmations:
        if len(confirmations) != 2:
            raise ValueError("repeatability gate requires exactly two declared confirmations")
        rates = [run["completed_operations_per_second"] for run in confirmations]
        p95s = [run["authorized_read_latency"]["p95_ms"] for run in confirmations]
        throughput_ratio = max(rates) / min(rates)
        latency_ratio = max(p95s) / min(p95s)
        comparison["repeatability"] = dict(
            limit=1.25, completed_throughput_max_min_ratio=throughput_ratio,
            saved_invoice_read_p95_max_min_ratio=latency_ratio,
            completed_throughput_mean=statistics.mean(rates),
            completed_throughput_sample_stdev=statistics.stdev(rates),
            saved_invoice_read_p95_mean_ms=statistics.mean(p95s),
            saved_invoice_read_p95_sample_stdev_ms=statistics.stdev(p95s),
            passed=throughput_ratio <= 1.25 and latency_ratio <= 1.25)
        operations = sorted(set().union(*(run["operation_counts"] for run in confirmations)))
        mix = {}
        for operation in operations:
            fractions = [run["operation_counts"].get(operation, 0) / run["attempts"] for run in confirmations]
            mix[operation] = dict(fractions=fractions, absolute_fraction_difference=abs(fractions[0] - fractions[1]))
        comparison["confirmation_operation_mix"] = mix
    return {"runs": results, "comparison": comparison}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pilot", type=Path, action="append", default=[])
    parser.add_argument("--confirmation", type=Path, action="append", default=[])
    args = parser.parse_args()
    metadata, hashes = from_directories(args.pilot, args.confirmation)
    rows = native_inputs(metadata, Path("."))
    if not rows:
        raise ValueError("no retained observations")
    report = summarize(rows, metadata)
    report["input_sha256"] = hashes
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["comparison"], indent=2))
    if any(run["unexpected"] or not run["guest_correctness_passed"] or not run["lifecycle"]["passed"]
           for run in report["runs"].values()):
        raise SystemExit(1)
    if not report["comparison"].get("repeatability", {}).get("passed", True):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
