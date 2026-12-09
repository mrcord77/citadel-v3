"""Compare two pairs of complete A6 runs with different API binaries."""

import argparse
import hashlib
import json
from pathlib import Path
import re

import analyze_integrated_workload as workload


def client_rpc(path):
    result = json.loads(path.read_bytes())
    matches = re.findall(r"^rpc (\d+) (\d+) \d+\s*$", result["stdout"], re.MULTILINE)
    if result["returncode"] or len(matches) != 1:
        raise ValueError(f"missing or ambiguous Linux NFS client RPC counters in {path}")
    return tuple(map(int, matches[0]))


def rpc_delta(directory):
    calls = retries = 0
    for guest in ("first", "second"):
        before = client_rpc(directory / f"{guest}.nfs-before.json")
        after = client_rpc(directory / f"{guest}.nfs-after.json")
        if after[0] <= before[0] or after[1] < before[1]:
            raise ValueError(f"missing activity or reset RPC counters on {directory}/{guest}")
        calls += after[0] - before[0]
        retries += after[1] - before[1]
    return calls, retries


def execution_inputs(directory):
    manifest = json.loads((directory / "input-manifest.json").read_bytes())
    # Per-run disk paths and fixture contents are intentionally distinct. The
    # client program, authority image and CLI must match across both products.
    files = dict(manifest["files"])
    del files["bin/citadel-api"]
    return (manifest["kernel_sha256"], manifest["base_initrd_sha256"],
            manifest["host_runner_sha256"], files)


def compare_pair(baseline, candidate):
    rpc = candidate["rpc_per_verified"] / baseline["rpc_per_verified"]
    p95 = candidate["saved_p95_ms"] / baseline["saved_p95_ms"]
    rate = candidate["requests_per_second"] / baseline["requests_per_second"]
    return dict(rpc_ratio=rpc, saved_p95_ratio=p95, throughput_ratio=rate,
                passed=(baseline["correct"] and candidate["correct"]
                        and rpc <= 0.90 and p95 <= 1.10 and rate >= 0.95))


def compare(pairs, expected):
    if len(pairs) != 2 or expected[0] == expected[1]:
        raise ValueError("two matched pairs and two different API binaries are required")
    sessions = {}
    shared_inputs = execution_inputs(pairs[0][0])
    common_profile = None
    used_boots = set()
    variability = {}
    for index, label in enumerate(("baseline", "candidate")):
        directories = [pair[index] for pair in pairs]
        metadata, _ = workload.from_directories([], directories)
        observations = workload.native_inputs(metadata, Path("."))
        analysis = workload.summarize(observations, metadata)
        variability[label] = analysis["comparison"]["repeatability"]
        for directory in directories:
            run = analysis["runs"][directory.name]
            profile = run["runtime_profile"].copy()
            api = profile.pop("api_sha256")
            if common_profile is None:
                common_profile = profile
            if api != expected[index] or profile != common_profile or execution_inputs(directory) != shared_inputs:
                raise ValueError(f"unexpected executable, guest inputs or workload profile in {directory}")
            if directory.name in sessions or used_boots.intersection(run["boot_ids"]):
                raise ValueError(f"run or guest is reused in {directory}")
            used_boots.update(run["boot_ids"])
            for offset, guest in enumerate(("first", "second")):
                summary = json.loads((directory / f"{guest}.summary.json").read_bytes())
                if summary["seed"] != profile["base_seed"] + offset:
                    raise ValueError(f"unexpected client seed in {directory}/{guest}")
            calls, retries = rpc_delta(directory)
            if not run["verified"]:
                raise ValueError(f"no verified requests in {directory}")
            correct = (run["attempts"] == run["verified"] and run["guest_correctness_passed"]
                       and run["lifecycle"]["passed"])
            counter_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in directory.glob("*.nfs-*.json")}
            sessions[directory.name] = dict(
                api_sha256=api, requests=run["attempts"], verified=run["verified"],
                operation_counts=run["operation_counts"], correct=correct,
                requests_per_second=run["completed_operations_per_second"],
                saved_p95_ms=run["authorized_read_latency"]["p95_ms"],
                client_rpc_calls=calls, client_retransmissions=retries,
                rpc_per_verified=calls / run["verified"], counter_hashes=counter_hashes)
    differences = [dict(baseline=b.name, candidate=c.name, **compare_pair(sessions[b.name], sessions[c.name]))
                   for b, c in pairs]
    return dict(profile=common_profile, sessions=sessions, pairs=differences, variability=variability,
                paired_gate_passed=all(pair["passed"] for pair in differences))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair", type=Path, nargs=2, action="append", required=True,
                        metavar=("BASELINE", "CANDIDATE"))
    parser.add_argument("--baseline-api-sha256", required=True)
    parser.add_argument("--candidate-api-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = compare(args.pair, (args.baseline_api_sha256, args.candidate_api_sha256))
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    raise SystemExit(0 if report["paired_gate_passed"] else 1)
