"""Measure a bounded mixed HTTP workload against a disposable Citadel guest."""
import base64
from collections import Counter
import concurrent.futures
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import sys
import threading
import time

import distributed_credential_guest as dg


def percentiles(values):
    ordered = sorted(values)
    return {name: ordered[max(0, math.ceil(len(ordered) * fraction) - 1)] if ordered else None
            for name, fraction in (("p50_ms", .5), ("p95_ms", .95), ("p99_ms", .99))}


def resource_sample(pid, start):
    proc = Path(f"/proc/{pid}")
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    disk_bytes = sum(path.stat().st_size for path in (dg.LOCAL / "data").rglob("*") if path.is_file())
    stat = (proc / "stat").read_text().split(") ", 1)[1].split()
    io = dict(line.split(":", 1) for line in (proc / "io").read_text().splitlines())
    return dict(monotonic_ns=time.monotonic_ns(), elapsed_seconds=time.monotonic() - start,
                rss_kib=int(status["VmRSS"].split()[0]),
                threads=int(status["Threads"]), fds=len(list((proc / "fd").iterdir())),
                cpu_ticks=int(stat[11]) + int(stat[12]),
                read_bytes=int(io["read_bytes"]), write_bytes=int(io["write_bytes"]),
                data_file_bytes=disk_bytes, data_allocated_bytes=sum(
                    path.stat().st_blocks * 512 for path in (dg.LOCAL / "data").rglob("*") if path.is_file()))


def load(command):
    seconds = float(command["seconds"])
    concurrency = int(command["concurrency"])
    label = command["label"]
    seed = int(command["seed"])
    paced = command.get("paced", False)
    if type(paced) is not bool or (paced and concurrency != 1):
        raise ValueError("paced endurance requires exactly one worker per service")
    maximum_seconds = 72 * 3600 if paced else 3600
    if not (0 < seconds <= maximum_seconds and 1 <= concurrency <= 32 and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", label)):
        raise ValueError("invalid measurement budget or label")
    root = dg.LOCAL / "a6"
    root.mkdir(mode=0o700, exist_ok=True)
    raw_path = root / f"{label}.requests.jsonl"
    resource_path = root / f"{label}.resources.jsonl"
    summary_path = root / f"{label}.summary.json"
    if any(path.exists() for path in (raw_path, resource_path, summary_path)):
        raise ValueError("measurement label already used")
    fixture = json.loads((dg.LOCAL / "fixture/state.json").read_text())
    if len(fixture["records"]) != len(set(fixture["plaintext"])):
        raise ValueError("fixture must contain distinct expected messages")
    tokens = {name: dg.token(name) for name in ("reader", "outsider", "warmed", "admin")}
    pid = int((dg.LOCAL / "api.pid").read_text())
    write_lock = threading.Lock()
    rows = []
    resources = []
    sampling_errors = []
    stopping = threading.Event()
    start = time.monotonic()
    start_ns = time.monotonic_ns()
    deadline = start + seconds
    # This endpoint retains invoice envelopes for repeated reads. Check that
    # property with the same valid envelope twice before collecting measurements.
    body = dict(blob=fixture["records"][0], aad="billing", context="a5")
    preflight = []
    for alias, expected in (("reader", 200), ("reader", 200), ("outsider", 400), ("warmed", 401)):
        status, result = dg.request(dg.PORT, "POST", "/api/v1/records/invoice/decrypt", tokens[alias], body)
        verified = status == expected and (result == {"plaintext": fixture["plaintext"][0]} if expected == 200
                                          else not isinstance(result, dict) or "plaintext" not in result)
        preflight.append(dict(alias=alias, status=status, expected_status=expected, verified=verified))
    if not all(row["verified"] for row in preflight):
        raise ValueError("valid/replay/domain/revoked preflight failed: " + json.dumps(preflight))

    def sample():
        while True:
            try:
                resources.append(resource_sample(pid, start))
            except (OSError, ValueError, KeyError) as error:
                sampling_errors.append(type(error).__name__)
            if stopping.wait(10):
                break

    with raw_path.open("x") as raw:
        def measure(worker, sequence, operation, alias, path, payload, expected_status, expected_plaintext=None):
            began = time.monotonic_ns()
            transport_error = None
            try:
                status, result = dg.request(dg.PORT, "POST", path, tokens[alias], payload)
            except Exception as error:
                status, result, transport_error = 0, None, type(error).__name__
            ended = time.monotonic_ns()
            exact = expected_plaintext is not None and result == {"plaintext": expected_plaintext}
            verified = status == expected_status
            if expected_plaintext is not None:
                verified = verified and exact
            elif expected_status != 200:
                verified = verified and (not isinstance(result, dict) or "plaintext" not in result)
            elif operation == "encrypt":
                verified = verified and isinstance(result, dict) and bool(result)
            row = dict(worker=worker, sequence=sequence, operation=operation, alias=alias,
                       start_monotonic_ns=began, end_monotonic_ns=ended, elapsed_ms=(ended - began) / 1e6,
                       status=status, expected_status=expected_status, exact=exact, verified=verified,
                       transport_error=transport_error)
            with write_lock:
                rows.append(row)
                raw.write(json.dumps(row) + "\n")
                raw.flush()
            return result if verified else None

        def worker(number):
            rng = random.Random(seed + number)
            sequence = 0
            while time.monotonic() < deadline:
                choice = sequence % 10
                index = rng.randrange(len(fixture["records"]))
                payload = dict(blob=fixture["records"][index], aad="billing", context="a5")
                if choice < 6:
                    measure(number, sequence, "stored-decrypt", "reader", "/api/v1/records/invoice/decrypt",
                            payload, 200, fixture["plaintext"][index])
                elif choice < 8:
                    plaintext = f"A6 {label} worker {number} item {sequence}\x00\u03bb" + "x" * 1024
                    encrypted = measure(number, sequence, "encrypt", "admin",
                                        f"/api/v1/keys/{fixture['key_id']}/records/invoice/encrypt",
                                        dict(plaintext=plaintext, aad="billing", context="a5"), 200)
                    if encrypted is not None:
                        measure(number, sequence, "new-decrypt", "reader", "/api/v1/records/invoice/decrypt",
                                dict(blob=encrypted, aad="billing", context="a5"), 200, plaintext)
                else:
                    alias, expected = ("outsider", 400) if choice == 8 else ("warmed", 401)
                    measure(number, sequence, "denied-decrypt", alias, "/api/v1/records/invoice/decrypt",
                            payload, expected)
                sequence += 1
                if paced:
                    # Bound raw evidence and audit growth, never catch up in a burst.
                    time.sleep(max(0, min(8, deadline - time.monotonic())))

        # Measure only the workload, after the functional preflight.
        start = time.monotonic()
        start_ns = time.monotonic_ns()
        deadline = start + seconds
        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                list(pool.map(worker, range(concurrency)))
        finally:
            stopping.set()
            sampler.join()
        end_ns = time.monotonic_ns()
        elapsed = (end_ns - start_ns) / 1e9
        raw.flush()
        os.fsync(raw.fileno())
    try:
        resources.append(resource_sample(pid, start))
    except (OSError, ValueError, KeyError) as error:
        sampling_errors.append(type(error).__name__)
    with resource_path.open("x") as stream:
        for row in resources:
            stream.write(json.dumps(row) + "\n")
    operations = {}
    for name in sorted({row["operation"] for row in rows}):
        group = [row for row in rows if row["operation"] == name]
        operations[name] = dict(completed=len(group), verified=sum(row["verified"] for row in group),
                                statuses=dict(Counter(str(row["status"]) for row in group)),
                                **percentiles([row["elapsed_ms"] for row in group]))
    summary = dict(label=label, seed=seed, seconds=seconds, concurrency=concurrency,
                   start_monotonic_ns=start_ns, end_monotonic_ns=end_ns, elapsed_seconds=elapsed,
                   dispatched=len(rows), completed=len(rows), outstanding=0,
                   verified=sum(row["verified"] for row in rows), requests_per_second=len(rows) / elapsed,
                   successful_decrypts_per_second=sum(row["exact"] for row in rows) / elapsed,
                   operations=operations, preflight=preflight, sampling_errors=sampling_errors,
                   raw_sha256=hashlib.sha256(raw_path.read_bytes()).hexdigest(),
                   paths=[str(raw_path), str(resource_path), str(summary_path)])
    if paced:
        starts = [row["start_monotonic_ns"] for row in rows]
        boundaries = [start_ns, *starts, end_ns]
        largest_gap = max((b - a) / 1e9 for a, b in zip(boundaries, boundaries[1:]))
        summary["paced"] = dict(pause_seconds=8, maximum_gap_seconds=largest_gap,
                                within_gap_budget=largest_gap <= 60)
    summary["correctness_passed"] = (bool(rows) and all(row["verified"] for row in rows)
                                     and not sampling_errors and len(operations) == 4
                                     and (not paced or summary["paced"]["within_gap_budget"]))
    summary_path.write_text(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run with Python assertions enabled")
    os.umask(0o077)
    command = json.loads(base64.b64decode(sys.argv[1], validate=True))
    if command["action"] != "load":
        raise ValueError("unknown workload action")
    print("A6_RESULT " + json.dumps(load(command)), flush=True)
