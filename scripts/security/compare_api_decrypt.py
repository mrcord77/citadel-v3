"""Linux loopback comparison of two release API binaries on identical unread records."""
import argparse
import concurrent.futures
import csv
import contextlib
import hashlib
import hmac
import http.client
import json
import math
import os
from pathlib import Path
import platform
import random
import secrets
import shutil
import statistics
import subprocess
import tempfile
import time

from replica_revocation import request, server, server_process


@contextlib.contextmanager
def compose_redis(env, temp):
    """Start only Redis in a unique Compose project; expose it only on loopback."""
    override = Path(temp) / "redis-port.yml"
    override.write_text('services:\n  redis:\n    ports:\n      - "127.0.0.1::6379"\n')
    compose_file = Path(__file__).resolve().parents[2] / "deploy/docker/docker-compose.yml"
    command = ["docker", "compose", "-p", "citadelbench" + secrets.token_hex(12),
               "-f", str(compose_file), "-f", str(override)]

    def invoke(*args):
        return subprocess.check_output(command + list(args), env=env, text=True).strip()

    def redis(*args):
        return invoke("exec", "-T", "redis", "redis-cli", "--raw", *args)

    try:
        invoke("up", "-d", "--wait", "--wait-timeout", "90", "redis")
        host, port = invoke("port", "redis", "6379").rsplit(":", 1)
        if host != "127.0.0.1":
            raise RuntimeError("benchmark Redis must be loopback only")
        for setting, value in (("appendonly", "yes"), ("appendfsync", "always")):
            if redis("CONFIG", "GET", setting).splitlines() != [setting, value]:
                raise RuntimeError(f"unexpected Redis persistence setting: {setting}")
        image = subprocess.check_output(["docker", "inspect", "--format", "{{.Image}}",
                                         invoke("ps", "-q", "redis")], text=True).strip()
        def recreate():
            expected = int(redis("DBSIZE"))
            invoke("up", "-d", "--force-recreate", "--wait", "--wait-timeout", "90", "redis")
            if expected < 1 or int(redis("DBSIZE")) != expected:
                raise RuntimeError("Redis did not restore the expected number of replay claims")
            return "redis://" + invoke("port", "redis", "6379")

        yield f"redis://127.0.0.1:{int(port)}", image, redis, recreate
    finally:
        invoke("down", "--volumes")


def fixtures(binary, data, env, token, count, stored=False, payload_bytes=1024, reader_count=0):
    records = []
    readers = []
    with server(binary, data, env) as port:
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            spec = {"name": kind, "key_type": kind}
            if parent:
                spec["parent_id"] = parent
            status, body = request(port, "POST", "/api/keys", token, spec)
            if status != 201:
                raise RuntimeError(f"create {kind}: {status}")
            parent = body["key_id"]
            if kind == "Domain":
                domain = parent
            if request(port, "POST", f"/api/keys/{parent}/activate", token, {})[0] != 200:
                raise RuntimeError(f"activate {kind} failed")
        for i in range(reader_count):
            status, reader = request(port, "POST", "/api/auth/keys", token,
                                     {"name": f"capacity-reader-{i}", "scopes": ["record-read"], "allowed_domains": [domain]})
            if status != 201:
                raise RuntimeError(f"could not provision scoped reader: {status}")
            readers.append(reader["api_key"])
        for i in range(count):
            plain = f"{i:08x}" + "x" * (payload_bytes - 10) + "\u03bb"
            assert len(plain.encode()) == payload_bytes
            route = f"/api/v1/keys/{parent}/records/{i}/encrypt" if stored else f"/api/keys/{parent}/encrypt"
            status, blob = request(port, "POST", route, token,
                                   {"plaintext": plain, "context": "comparison", "aad": "api"})
            if status != 200 or not blob["ciphertext_hex"]:
                raise RuntimeError(f"fixture encryption failed: {status}")
            read_route = f"/api/v1/records/{i}/decrypt" if stored else "/api/decrypt"
            records.append((read_route, plain.encode(), {"blob": blob, "context": "comparison", "aad": "api"}))
    return records, readers or [token]


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def verify_redis_recovery(binary, source, env, token, records, recreate):
    env = dict(env, CITADEL_REDIS_PREFIX="recovery:" + secrets.token_hex(16) + ":")
    if "CITADEL_REVOCATION_DIR" in env:
        env["CITADEL_API_KEYS_PATH"] = str(source / "api-keys.json")

    def verify_unread(port, record):
        route, expected, payload = record
        status, body = request(port, "POST", route, token, payload)
        if status != 200 or body.get("plaintext", "").encode() != expected:
            raise RuntimeError(f"unread recovery control failed: {status}")

    with server(binary, source, env) as port:
        verify_unread(port, records[0])
    env["CITADEL_REDIS_URL"] = recreate()
    with server(binary, source, env) as port:
        status, body = request(port, "POST", records[0][0], token, records[0][2])
        if status not in (400, 403, 409) or "plaintext" in body:
            raise RuntimeError(f"previously read record accepted after restart: {status}")
        verify_unread(port, records[1])


def measure(binary, source, env, token, records, concurrency, redis=None, capacity_pilot=False, readers=None):
    readers = readers or [token]
    with tempfile.TemporaryDirectory(dir=source.parent) as temp:
        data = Path(temp) / "data"
        shutil.copytree(source, data)
        if redis:
            env = dict(env, CITADEL_REDIS_PREFIX="test:" + secrets.token_hex(16) + ":")
            initial_size = int(redis("DBSIZE"))
        if "CITADEL_REVOCATION_DIR" in env:
            env = dict(env, CITADEL_API_KEYS_PATH=str(data / "api-keys.json"))
        with server_process(binary, data, env) as (port, proc):
            def decrypt(record, reader, observe_refusals=False):
                route, expected, payload = record
                start = time.perf_counter_ns()
                try:
                    status, body = request(port, "POST", route, reader, payload)
                except (OSError, http.client.HTTPException) as error:
                    if not observe_refusals:
                        raise
                    return (time.perf_counter_ns() - start) / 1e6, type(error).__name__
                elapsed = time.perf_counter_ns() - start
                if observe_refusals and status in (429, 503, 504) and (
                        body is None or isinstance(body, dict) and not {"plaintext", "plaintext_hex"} & body.keys()):
                    reasons = {"active request capacity exhausted for this API key": "credential-limit",
                               "request capacity exhausted": "service-limit"}
                    reason = reasons.get(body.get("error") if body else None, "unclassified")
                    return elapsed / 1e6, f"{status}:{reason}"
                if status != 200 or not isinstance(body, dict) or body.get("plaintext", "").encode() != expected:
                    raise RuntimeError(f"decrypt failed status or plaintext verification: {status}")
                return elapsed / 1e6, "200"

            with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                def measured(item):
                    i, record = item
                    return decrypt(record, readers[i % len(readers)], capacity_pilot)
                warmup = list(pool.map(measured, enumerate(records[:16])))
                cpu = cpu_seconds(proc.pid)
                io_path = Path(f"/proc/{proc.pid}/io")
                def written_bytes():
                    return int(next(line.split()[1] for line in io_path.read_text().splitlines()
                                    if line.startswith("write_bytes:")))
                writes_before = written_bytes()
                start = time.perf_counter()
                attempts = list(pool.map(measured, enumerate(records[16:])))
                duration = time.perf_counter() - start
                cpu_used = cpu_seconds(proc.pid) - cpu
                writes = written_bytes() - writes_before
                peak_kib = int(next(line.split()[1] for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines()
                                    if line.startswith("VmHWM:")))
            if records[-1][0] != "/api/decrypt":
                decrypt(records[-1], readers[-1])
                _, _, payload = records[-1]
                status, body = request(port, "POST", "/api/v1/records/other/decrypt", readers[-1], payload)
                if status != 400 or "plaintext" in body:
                    raise RuntimeError(f"wrong record ID returned unexpected status or plaintext: {status}")
                decrypt(records[-1], readers[-1])
            elif redis:
                # Outside the timing interval, verify the chosen backend actually recorded the operations.
                status, body = request(port, "POST", records[-1][0], token, records[-1][2])
                if status not in (400, 403, 409) or "plaintext" in body:
                    raise RuntimeError(f"duplicate decrypt returned unexpected response: {status}")
                if int(redis("DBSIZE")) - initial_size != len(records):
                    raise RuntimeError("durable replay claims differ from the number of unique decryptions")
    ordered = sorted(latency for latency, status in attempts if status == "200")
    def percentile(q):
        return ordered[math.ceil(q * len(ordered)) - 1] if ordered else None
    metrics = (statistics.median(ordered) if ordered else None, percentile(.95), len(ordered) / duration,
               1000 * cpu_used / len(ordered) if ordered else None, percentile(.99), peak_kib, writes)
    return attempts, metrics, warmup


def summarize(output):
    """Summarize paired batches, using the frozen bounds for 12-pair comparisons."""
    with (output / "batches.csv").open() as f:
        rows = list(csv.DictReader(f))
    metrics = ("p50_ms", "p95_ms", "verified_decrypts_s", "server_cpu_ms_per_decrypt")
    if rows and "p99_ms" in rows[0]:
        metrics += ("p99_ms", "server_peak_rss_kib", "server_write_bytes")
    result = {}
    for concurrency in sorted({int(r["concurrency"]) for r in rows}):
        arms = {a: {int(r["pair"]): r for r in rows
                    if int(r["concurrency"]) == concurrency and r["arm"] == a}
                for a in ("current", "candidate")}
        pairs = sorted(arms["current"])
        if set(pairs) != set(arms["candidate"]) or not pairs:
            raise ValueError("incomplete paired observations")
        def batch_median(observations, metric):
            values = [row[metric] for row in observations.values()]
            return statistics.median(map(float, values)) if all(v != "" for v in values) else None
        summary = {a: {m: batch_median(observations, m)
                       for m in metrics} for a, observations in arms.items()}
        if len(pairs) == 12:
            def ratios(metric):
                return sorted(float(arms["candidate"][i][metric]) / float(arms["current"][i][metric])
                              for i in pairs)
            latency = ratios("p95_ms")
            throughput = ratios("verified_decrypts_s")
            verdict = "inconclusive"
            if latency[9] <= 1.10 and throughput[2] >= .95:
                verdict = "meets budget"
            elif statistics.median(latency) > 1.10 or statistics.median(throughput) < .95:
                verdict = "point estimate outside budget"
            summary["budget"] = {"p95_ratio_median": statistics.median(latency),
                                 "p95_ratio_upper": latency[9],
                                 "throughput_ratio_median": statistics.median(throughput),
                                 "throughput_ratio_lower": throughput[2], "verdict": verdict}
        result[str(concurrency)] = summary
    (output / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("current", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 8])
    parser.add_argument("--pairs", type=int, default=6)
    parser.add_argument("--requests", type=int, default=128)
    parser.add_argument("--payload-bytes", type=int, choices=(1024, 65536, 262144), default=1024)
    parser.add_argument("--capacity-pilot", action="store_true", help="record unavailable reads across the grid; requires two stored-record pairs")
    parser.add_argument("--reader-count", type=int, choices=(1, 16), help="provision scoped readers and distribute requests round-robin")
    parser.add_argument("--history-cli", type=Path, help="initialize retained history and use file-backed shared credentials")
    parser.add_argument("--data-parent", type=Path, help="existing temporary data and file-replay storage parent")
    parser.add_argument("--journal-parent", type=Path)
    parser.add_argument("--checkpoint-parent", type=Path)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--compose-redis", action="store_true",
                        help="start the repository's Redis service in a disposable loopback Compose project")
    parser.add_argument("--check-budget", action="store_true",
                        help="require both frozen concurrency gates to qualify; otherwise exit 2")
    parser.add_argument("--stored-records", action="store_true", help="measure repeatable application record reads")
    args = parser.parse_args()
    if args.reader_count and not (args.capacity_pilot or
                                  args.check_budget and args.stored_records and args.reader_count == 16):
        parser.error("scoped readers require the capacity pilot or the 16-reader stored-record budget")
    if args.capacity_pilot and (not args.stored_records or args.pairs != 2 or args.check_budget):
        parser.error("availability diagnostics require two stored-record pairs outside the release budget")
    if args.stored_records and args.compose_redis:
        parser.error("the Redis replay recovery workload exercises single-use messages")
    if len(set(args.concurrency)) != len(args.concurrency):
        parser.error("concurrency levels must be unique")
    if args.check_budget and (args.payload_bytes != 1024 or args.pairs != 12 or args.requests != 128 or set(args.concurrency) != {8, 32}
                              or not args.history_cli):
        parser.error("the release budget requires 12 pairs, 128 requests, protected history, and concurrency 8 and 32")
    if (args.journal_parent or args.checkpoint_parent) and not args.history_cli:
        parser.error("history parents require --history-cli")
    if min(args.concurrency) < 1 or args.pairs < 2 or args.requests < max(args.concurrency):
        parser.error("require positive concurrency, at least two pairs and enough requests")
    args.out.mkdir(parents=True, exist_ok=False)
    binaries = {arm: getattr(args, arm).resolve() for arm in ("current", "candidate")}
    metadata = {"binary_sha256": {a: hashlib.sha256(p.read_bytes()).hexdigest() for a, p in binaries.items()},
                "workload": "stored-record" if args.stored_records else "single-use-message", "host": platform.platform(), "cpu_affinity": sorted(os.sched_getaffinity(0)),
                "pairs": args.pairs, "requests_per_batch": args.requests, "concurrency": args.concurrency,
                "independent_history": bool(args.history_cli), "payload_bytes": args.payload_bytes, "warmup_requests": 16, "replay_store": "file", "order_seed": args.seed}
    token, master = secrets.token_hex(20), secrets.token_bytes(32)
    metadata["reader_identity"] = "scoped-record-read" if args.reader_count else "bootstrap"
    metadata["reader_count"] = args.reader_count or 1
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest(),
               CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_RATE_LIMIT_RPS="10000", CITADEL_RATE_LIMIT_BURST="20000")
    rng = random.Random(metadata["order_seed"])
    with tempfile.TemporaryDirectory(dir=args.data_parent) as temp, contextlib.ExitStack() as stack, (args.out / "requests.csv").open("w", newline="") as raw, (args.out / "batches.csv").open("w", newline="") as batches:
        source = Path(temp) / "fixture"
        mounts = {"data": Path(temp)}
        if args.history_cli:
            for role, variable, parent in (("journal", "CITADEL_REVOCATION_DIR", args.journal_parent),
                                           ("checkpoint", "CITADEL_CHECKPOINT_DIR", args.checkpoint_parent)):
                directory = stack.enter_context(tempfile.TemporaryDirectory(dir=parent))
                env[variable] = directory
                mounts[role] = Path(directory)
            subprocess.run([args.history_cli.resolve(), "backup", "init-revocations"],
                           env=dict(env, CITADEL_DATA_DIR=str(source)), check=True)
        metadata["filesystems"] = {role: subprocess.check_output(
            ["stat", "-f", "-c", "%T", path], text=True).strip() for role, path in mounts.items()}
        redis = None
        if args.compose_redis:
            url, image, redis, recreate = stack.enter_context(compose_redis(env, temp))
            env.update(CITADEL_REPLAY_STORE="redis", CITADEL_REDIS_URL=url)
            metadata.update(replay_store="redis", redis_image=image, appendonly="yes", appendfsync="always")
        (args.out / "environment.json").write_text(json.dumps(metadata, indent=2))
        records, readers = fixtures(binaries["current"], source, env, token, args.requests + 16, args.stored_records, args.payload_bytes, args.reader_count or 0)
        r, b = csv.writer(raw), csv.writer(batches)
        r.writerow(["concurrency", "pair", "order", "arm", "request", "latency_ms", "status"])
        refused = 0
        warmup_refused = 0
        b.writerow(["concurrency", "pair", "order", "arm", "p50_ms", "p95_ms", "verified_decrypts_s", "server_cpu_ms_per_decrypt",
                    "p99_ms", "server_peak_rss_kib", "server_write_bytes"])
        for concurrency in args.concurrency:
            orders = list(range(args.pairs))
            rng.shuffle(orders)
            for pair, order in enumerate(orders):
                arms = ["current", "candidate"] if order % 2 == 0 else ["candidate", "current"]
                for index, arm in enumerate(arms):
                    attempts, metrics, warmup = measure(binaries[arm], source, env, token, records, concurrency, redis, args.capacity_pilot, readers)
                    refused += sum(status != "200" for _, status in attempts)
                    warmup_refused += sum(status != "200" for _, status in warmup)
                    r.writerows((concurrency, pair, index, arm, i, t, status) for i, (t, status) in enumerate(attempts))
                    b.writerow((concurrency, pair, index, arm, *metrics))
                    raw.flush()
                    batches.flush()
        if redis:
            verify_redis_recovery(binaries["candidate"], source, env, token, records, recreate)
    summary = summarize(args.out)
    total = len(args.concurrency) * args.pairs * 2 * args.requests
    print(f"Verified {total - refused} of {total} measured plaintext responses")
    if args.capacity_pilot:
        counts = dict(attempts=total, verified=total-refused, unavailable=refused, warmup_unavailable=warmup_refused)
        (args.out / "availability.json").write_text(json.dumps(counts, indent=2) + "\n")
    if args.check_budget and any(row["budget"]["verdict"] != "meets budget" for row in summary.values()):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
