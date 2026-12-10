"""Qualify the Linux file profile on disposable encrypted data and loopback HTTP."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading

from replica_revocation import request, server_process


def exercise(api, root, results, cli=None):
    checks = results["checks"]

    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        checks.append(name)
        print("PASS", name, flush=True)

    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_REPLAY_STORE="file", CITADEL_RATE_LIMIT_RPS="1000",
               CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    data = root / "data"

    def refuses_start(name, expected):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with subprocess.Popen([str(api)], env=dict(env, CITADEL_DATA_DIR=str(data),
                              CITADEL_PORT=str(port)), stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE) as process:
            try:
                _, errors = process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise AssertionError(name + " did not exit")
            check(name + " exits unsuccessfully", process.returncode != 0)
            diagnostic = errors.decode(errors="replace").replace(master.hex(), "[master]").replace(admin, "[credential]")
            results.setdefault("startup_refusals", []).append(dict(case=name, exit=process.returncode,
                                                                   diagnostic=diagnostic))
            check(name + " reports the affected store", expected in diagnostic)

    with server_process(str(api), data, env) as (port, process):
        audit_before = (data / "citadel-audit.jsonl").read_bytes()
        refuses_start("second writer", "resource catalog already has a writer")
        check("rejected writer leaves audit unchanged", (data / "citadel-audit.jsonl").read_bytes() == audit_before)
        check("original writer remains alive", process.poll() is None)
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            spec = dict(name="storage-" + kind, key_type=kind)
            if parent:
                spec["parent_id"] = parent
            status, body = request(port, "POST", "/api/keys", admin, spec)
            check("create " + kind, status == 201)
            parent = body["key_id"]
            if kind == "KeyEncrypting":
                wrapping_key = parent
            check("activate " + kind, request(port, "POST", f"/api/keys/{parent}/activate", admin, {})[0] == 200)
        plaintext = base64.b64encode(b"Original managed invoice " + secrets.token_bytes(32)).decode()
        if cli:
            def run_cli(*args):
                return subprocess.run([str(cli), "--data-dir", str(data), *args], env=env,
                                      capture_output=True, text=True, timeout=15)
            before = (data / "citadel-audit.jsonl").read_bytes()
            busy = run_cli("key", "rotate", parent)
            check("offline CLI refuses a store owned by the API",
                  busy.returncode != 0 and "writer lease" in busy.stderr)
            check("refused CLI leaves audit bytes unchanged", (data / "citadel-audit.jsonl").read_bytes() == before)
            check("online read-only CLI inspection works", run_cli("key", "inspect", parent).returncode == 0)
            record_path = f"/api/v1/keys/{parent}/records/invoice/encrypt"
            fields = dict(aad="account", context="offline-rotation")
            status, record = request(port, "POST", record_path, admin, dict(fields, plaintext=plaintext))
            check("record stored before offline CLI rotation", status == 200)
        associated = dict(aad="file-state", context="recovery")
        status, blob = request(port, "POST", f"/api/keys/{parent}/encrypt", admin,
                               dict(associated, plaintext=plaintext))
        check("encrypt managed message", status == 200)
        payload = dict(associated, blob=blob)
        barrier = threading.Barrier(16)

        def contender(_):
            barrier.wait(timeout=15)
            return request(port, "POST", "/api/decrypt", admin, payload)

        with ThreadPoolExecutor(max_workers=16) as pool:
            responses = list(pool.map(contender, range(16)))
        results["concurrent_statuses"] = [status for status, _ in responses]
        successes = [body for status, body in responses if status == 200]
        check("exactly one of sixteen concurrent claims succeeds", len(successes) == 1)
        check("winning claim returns exact original message", successes[0].get("plaintext") == plaintext)
        check("all losing claims deny without plaintext", all(
            400 <= status < 500 and "plaintext" not in body
            for status, body in responses if status != 200))
        process.kill()
        process.wait(timeout=5)

    if cli:
        rotated = run_cli("key", "rotate", parent)
        check("offline CLI rotates after API exit", rotated.returncode == 0)
        pending = run_cli("key", "generate", "--name", "offline-pending", "--key-type", "dek", "--parent", wrapping_key)
        check("offline generation creates a pending key", pending.returncode == 0)
        metadata = json.loads(run_cli("key", "inspect", "offline-pending", "--output", "json").stdout)
        pending_id = metadata["id"]
        check("generation prints an actionable activation command", "citadel key activate " + pending_id in pending.stdout)
        check("pending inventory includes safe version state", metadata["state"].lower() == "pending"
              and metadata["versions"][0]["disabled"] is False and metadata["versions"][0]["destroyed"] is False)

    replay = data / "replay.json"
    original_replay = replay.read_bytes()
    check("successful claim persisted before hard process kill", len(json.loads(original_replay)) == 1)
    with server_process(str(api), data, env) as (port, _):
        status, body = request(port, "POST", "/api/decrypt", admin, payload)
        check("claimed ciphertext denied after restart", 400 <= status < 500 and "plaintext" not in body)
        if cli:
            status, denied = request(port, "POST", f"/api/keys/{pending_id}/encrypt", admin, dict(associated, plaintext=plaintext))
            check("pending CLI-created key cannot encrypt", 400 <= status < 500 and "ciphertext" not in denied)
            busy = run_cli("key", "activate", pending_id)
            check("online owner blocks offline activation", busy.returncode != 0 and "writer lease" in busy.stderr)
            status, old = request(port, "POST", "/api/v1/records/invoice/decrypt", admin, dict(fields, blob=record))
            check("rotated store still reads exact historical record", status == 200 and old.get("plaintext") == plaintext)
            status, version = request(port, "GET", f"/api/v2/kms/keys/{parent}/versions/2", admin)
            check("API observes new CLI-created primary", status == 200 and version.get("current") is True)
        status, fresh = request(port, "POST", f"/api/keys/{parent}/encrypt", admin,
                                dict(associated, plaintext=plaintext))
        check("restart can create a fresh managed message", status == 200)
        status, body = request(port, "POST", "/api/decrypt", admin, dict(associated, blob=fresh))
        check("restart recovers exact fresh message", status == 200 and body.get("plaintext") == plaintext)

    if cli:
        check("offline activation requires full key ID", run_cli("key", "activate", pending_id[:8]).returncode != 0)
        check("offline activation succeeds after API exit", run_cli("key", "activate", pending_id).returncode == 0)
    original_replay = replay.read_bytes()
    corrupt = original_replay[:len(original_replay) // 2]
    replay.write_bytes(corrupt)
    refuses_start("truncated replay", "Replay store init failed")
    check("failed startup preserves corrupt replay evidence", replay.read_bytes() == corrupt)
    replay.write_bytes(original_replay)
    audit = data / "citadel-audit.jsonl"
    original_audit = audit.read_bytes()
    corrupt_audit = original_audit + b'{"partial":'
    audit.write_bytes(corrupt_audit)
    refuses_start("partial audit tail", "Audit chain recovery failed")
    check("failed startup preserves partial audit evidence", audit.read_bytes() == corrupt_audit)
    audit.write_bytes(original_audit)
    with server_process(str(api), data, env) as (port, _):
        status, body = request(port, "POST", "/api/decrypt", admin, payload)
        check("explicit restoration preserves earlier replay denial", 400 <= status < 500 and "plaintext" not in body)
        check("explicit restoration returns healthy service", request(port, "GET", "/health", "")[0] == 200)
        if cli:
            status, encrypted = request(port, "POST", f"/api/keys/{pending_id}/encrypt", admin, dict(associated, plaintext=plaintext))
            check("API uses the offline-activated key", status == 200)
            status, opened = request(port, "POST", "/api/decrypt", admin, dict(associated, blob=encrypted))
            check("newly activated key recovers exact original invoice", status == 200 and opened.get("plaintext") == plaintext)
            check("operator revokes the activated key", request(port, "POST", f"/api/keys/{pending_id}/revoke",
                  admin, {"reason":"offline lifecycle rehearsal"})[0] == 200)
    if cli:
        check("offline activation cannot reverse revocation", run_cli("key", "activate", pending_id).returncode != 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("--cli", type=Path, help="also verify offline writer exclusion and recovery")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    api = args.api.resolve()
    results = dict(requirements=["G43", "G44", "G45"], profile="Linux file single writer",
                   started_utc=datetime.now(timezone.utc).isoformat(), checks=[], result="FAIL",
                   api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                   boundaries=["One Linux kernel", "Process kill, no hardware power cut",
                               "No database adapter, outbox or multi-writer qualification",
                               "Audit tail deletion needs an independently retained checkpoint"])
    try:
        with tempfile.TemporaryDirectory(prefix="citadel-file-state-") as temporary:
            try:
                cli = args.cli.resolve() if args.cli else None
                if cli:
                    results["cli_sha256"] = hashlib.sha256(cli.read_bytes()).hexdigest()
                exercise(api, Path(temporary), results, cli)
            except Exception:
                audit = Path(temporary) / "data" / "citadel-audit.jsonl"
                if audit.exists():
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    artifact = args.output.with_suffix(".audit.jsonl")
                    artifact.write_bytes(audit.read_bytes())
                    results["failed_audit_sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
                raise
        results["result"] = "PASS"
    except Exception as error:
        results["error"] = str(error)
        raise
    finally:
        results["finished_utc"] = datetime.now(timezone.utc).isoformat()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(results, indent=2) + "\n")
