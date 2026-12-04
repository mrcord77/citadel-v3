"""Compare two local Git revisions on an identical public KEM workload (Linux)."""
import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import tempfile


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(revision, label, root, probe, target):
    checkout = root / label
    checkout.mkdir()
    with subprocess.Popen(["git", "archive", revision], stdout=subprocess.PIPE) as archive:
        subprocess.run(["tar", "-xf", "-", "-C", checkout], stdin=archive.stdout, check=True)
        if archive.wait():
            raise RuntimeError("git archive failed")
    shutil.copyfile(probe, checkout / "citadel-envelope/examples/decap_workload.rs")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["CARGO_TARGET_DIR"] = str(target)
    subprocess.run(["cargo", "build", "--release", "--locked", "-p", "citadel-envelope",
                    "--features", "kat", "--example", "decap_workload"], cwd=checkout, env=env, check=True)
    binary = root / (label + "-probe")
    shutil.copy2(target / "release/examples/decap_workload", binary)
    return binary


def summary(values):
    ordered = sorted(values)
    n = len(values)
    # Exact binomial order-statistic interval for the population median under independent pairs.
    k = 0
    while sum(math.comb(n, j) for j in range(k + 1)) / 2**n <= .025:
        k += 1
    return {"median_percent": statistics.median(values),
            "median_95pct_interval_percent": [ordered[k - 1], ordered[n - k]]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline")
    parser.add_argument("candidate")
    parser.add_argument("out", type=Path, help="new output directory")
    parser.add_argument("--pairs", type=int, default=40)
    parser.add_argument("--seed", type=int, default=20261203)
    args = parser.parse_args()
    if not 12 <= args.pairs <= 1000:
        parser.error("choose 12 through 1000 paired blocks")
    args.out.mkdir(parents=True, exist_ok=False)
    revisions = {k: output("git", "rev-parse", "--verify", "--end-of-options", v + "^{commit}")
                 for k, v in (("baseline", args.baseline), ("candidate", args.candidate))}
    probe = Path(__file__).resolve().parents[2] / "citadel-envelope/examples/decap_workload.rs"
    rng = random.Random(args.seed)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        target = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
        binaries = {name: build(ref, name, root, probe, target) for name, ref in revisions.items()}
        meta = {"revisions": revisions, "binary_sha256": {n: sha(p) for n, p in binaries.items()},
                "probe_sha256": sha(probe), "runner_sha256": sha(Path(__file__)),
                "rustc": output("rustc", "-vV"), "kernel": platform.platform(),
                "cpu": output("lscpu"), "allowed_cpus": sorted(os.sched_getaffinity(0)),
                "rustflags": os.environ.get("RUSTFLAGS", ""), "seed": args.seed, "pairs": args.pairs,
                "operations_per_batch": 512}
        (args.out / "environment.json").write_text(json.dumps(meta, indent=2))
        differences, control = [], []
        with (args.out / "samples.csv").open("w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(("block", "order", "arm", "elapsed_ns"))
            for block in range(args.pairs):
                arms = ["baseline", "candidate", "control_a", "control_b"]
                rng.shuffle(arms)
                elapsed = {}
                for order, arm in enumerate(arms):
                    elapsed[arm] = int(output(binaries.get(arm, binaries["baseline"])))
                    if elapsed[arm] <= 0:
                        raise RuntimeError("invalid timing")
                    writer.writerow((block, order, arm, elapsed[arm]))
                f.flush()
                differences.append(100 * (elapsed["candidate"] / elapsed["baseline"] - 1))
                control.append(100 * (elapsed["control_b"] / elapsed["control_a"] - 1))
        report = {"candidate_vs_baseline": summary(differences), "baseline_vs_itself": summary(control)}
        (args.out / "summary.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report))


if __name__ == "__main__":
    main()
