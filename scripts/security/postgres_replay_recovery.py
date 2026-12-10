"""Exercise PostgreSQL replay through two API processes and a disposable database."""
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
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from replica_revocation import request, server_process


def run(api, probe, output):
    results = dict(result="FAIL", requirements=["G44", "G45"], checks=[],
                   started_utc=datetime.now(timezone.utc).isoformat(),
                   api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                   probe_sha256=hashlib.sha256(probe.read_bytes()).hexdigest(),
                   boundaries=["One Linux kernel", "PostgreSQL loopback only",
                               "Separate local key stores copied from a stopped fixture",
                               "Replay state only; key state and credentials retain existing adapters"])
    name = "citadel-a4-pg-" + secrets.token_hex(5)
    password = secrets.token_hex(24)
    created = False

    def docker(*args):
        return subprocess.check_output(["docker", *args], text=True, stderr=subprocess.STDOUT).strip()

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        results["checks"].append(label)
        print("PASS", label, flush=True)

    try:
        results["database_image"] = docker("image", "inspect", "postgres:16-alpine", "--format", "{{.Id}}")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            database_port = listener.getsockname()[1]
        docker("run", "--detach", "--name", name, "--memory", "192m", "--cpus", "1",
               "-e", "POSTGRES_PASSWORD=" + password,
               "-p", f"127.0.0.1:{database_port}:5432", "postgres:16-alpine")
        created = True
        ready = False
        for _ in range(100):
            response = subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                      capture_output=True)
            if response.returncode == 0:
                ready = True
                break
            time.sleep(.1)
        check("disposable PostgreSQL becomes ready", ready)
        port = int(docker("port", name, "5432/tcp").rsplit(":", 1)[1])
        connection = f"host=127.0.0.1 port={port} user=postgres password={password} dbname=postgres"
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
                   CITADEL_REPLAY_STORE="postgres", CITADEL_POSTGRES_URL=connection,
                   CITADEL_POSTGRES_REPLAY_NAMESPACE=name, CITADEL_RATE_LIMIT_RPS="1000",
                   CITADEL_RATE_LIMIT_BURST="10000",
                   CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())

        def startup_refuses(arguments, directory, expected, override=None):
            response = subprocess.run([str(api), *arguments],
                                      env=dict(env if override is None else override, CITADEL_DATA_DIR=str(directory), CITADEL_PORT="0"),
                                      capture_output=True, text=True, timeout=12)
            check(expected, response.returncode != 0 and expected in response.stderr)

        with tempfile.TemporaryDirectory(prefix="citadel-pg-replay-") as temporary:
            first, second = Path(temporary) / "a", Path(temporary) / "b"
            startup_refuses([], first, "PostgreSQL replay schema unavailable")
            initialization = subprocess.run([str(api), "--init-postgres-replay"], env=env, capture_output=True)
            check("explicit database initialization succeeds", initialization.returncode == 0)
            initialization = subprocess.run([str(api), "--init-postgres-replay"], env=env, capture_output=True)
            check("explicit initialization retry preserves schema", initialization.returncode == 0)
            with server_process(str(api), first, env) as (a, _):
                parent = None
                for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                    spec = dict(name="postgres-" + kind, key_type=kind)
                    if parent:
                        spec["parent_id"] = parent
                    status, body = request(a, "POST", "/api/keys", admin, spec)
                    check("create " + kind, status == 201)
                    parent = body["key_id"]
                    check("activate " + kind,
                          request(a, "POST", f"/api/keys/{parent}/activate", admin, {})[0] == 200)
                plaintext = base64.b64encode(b"Two-process invoice " + secrets.token_bytes(32)).decode()
                associated = dict(aad="postgres", context="replay")

                def encrypt(port):
                    status, blob = request(port, "POST", f"/api/keys/{parent}/encrypt", admin,
                                           dict(associated, plaintext=plaintext))
                    check("encrypt exact fixture", status == 200)
                    return blob

                blob = encrypt(a)
                released_blob = encrypt(a)
                outage_blob = encrypt(a)
                identity_blob = encrypt(a)
                deadline_blob = encrypt(a)
            shutil.copytree(first, second)
            with server_process(str(api), first, env) as (a, process_a), \
                    server_process(str(api), second, env) as (b, process_b):
                payload = dict(associated, blob=blob)
                barrier = threading.Barrier(16)

                def contender(index):
                    barrier.wait(timeout=15)
                    return request(a if index % 2 else b, "POST", "/api/decrypt", admin, payload)

                with ThreadPoolExecutor(max_workers=16) as pool:
                    responses = list(pool.map(contender, range(16)))
                results["paired_claim_statuses"] = [status for status, _ in responses]
                winners = [body for status, body in responses if status == 200]
                check("exactly one cross-process claim succeeds", len(winners) == 1)
                check("winner recovers exact original invoice", winners[0].get("plaintext") == plaintext)
                check("fifteen losing claims return no plaintext", all(
                    status == 400 and "plaintext" not in body for status, body in responses if status != 200))
                # Alter authenticated context while retaining identical ciphertext,
                # nonce and tag. The failed attempt must release its own claim.
                status, body = request(a, "POST", "/api/decrypt", admin,
                                       dict(associated, blob=released_blob, context="wrong-context"))
                check("wrong context fails without plaintext", status == 400 and "plaintext" not in body)
                status, body = request(b, "POST", "/api/decrypt", admin, dict(associated, blob=released_blob))
                check("failed attempt releases claim for exact valid message", status == 200 and body.get("plaintext") == plaintext)
                docker("stop", "--time", "1", name)
                for port in (a, b):
                    status, body = request(port, "POST", "/api/decrypt", admin, dict(associated, blob=outage_blob))
                    check("database outage denies without plaintext", status == 400 and "plaintext" not in body)
                check("both APIs remain alive through database outage",
                      process_a.poll() is None and process_b.poll() is None)
                docker("start", name)
                for _ in range(100):
                    if subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                      capture_output=True).returncode == 0:
                        break
                    time.sleep(.1)
                status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=outage_blob))
                check("reconnected database permits previously denied fresh message", status == 200 and body.get("plaintext") == plaintext)
                for port in (a, b):
                    status, body = request(port, "POST", "/api/decrypt", admin, payload)
                    check("database restart preserves successful replay denial", status == 400 and "plaintext" not in body)
                namespace_hash = hashlib.sha256(name.encode()).hexdigest()
                authority = docker("exec", name, "psql", "-U", "postgres", "-At", "-c",
                                   "SELECT encode(authority,'hex') FROM citadel_state.replay_namespaces "
                                   f"WHERE namespace=decode('{namespace_hash}','hex')")
                docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                       "UPDATE citadel_state.replay_namespaces SET authority=decode(repeat('ab',16),'hex') "
                       f"WHERE namespace=decode('{namespace_hash}','hex')")
                for port in (a, b):
                    status, body = request(port, "POST", "/api/decrypt", admin, dict(associated, blob=identity_blob))
                    check("running API denies changed replay authority", status == 400 and "plaintext" not in body)
                docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                       f"UPDATE citadel_state.replay_namespaces SET authority=decode('{authority}','hex') "
                       f"WHERE namespace=decode('{namespace_hash}','hex')")
                status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=identity_blob))
                check("restored authority permits exact previously denied message", status == 200 and body.get("plaintext") == plaintext)
                deadline_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-deadline")
                initialized = subprocess.run([str(api), "--init-postgres-replay"], env=deadline_env, capture_output=True)
                check("deadline probe namespace initialized", initialized.returncode == 0)
                with subprocess.Popen([str(probe), "--deadline"], env=deadline_env, stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as deadline_probe:
                    check("deadline probe ready before suspension", deadline_probe.stdout.readline().strip() == "READY_PAUSE")
                    docker("pause", name)
                    try:
                        deadline_probe.stdin.write("paused\n")
                        deadline_probe.stdin.flush()
                        started = time.monotonic()
                        status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=deadline_blob))
                        elapsed = time.monotonic() - started
                        results["paused_api_seconds"] = elapsed
                        check("paused database returns denial within ten seconds",
                              elapsed < 10 and status == 400 and "plaintext" not in body)
                        deadline_report = deadline_probe.stdout.readline().strip()
                        ready = deadline_probe.stdout.readline().strip()
                        check("bounded worker probe reaches its deadline", deadline_report.startswith("PASS deadline_seconds=") and ready == "READY_RESUME")
                    finally:
                        docker("unpause", name)
                    deadline_probe.stdin.write("resumed\n")
                    deadline_probe.stdin.flush()
                    stdout, stderr = deadline_probe.communicate(timeout=20)
                    results["deadline_probe"] = dict(report=deadline_report, stdout=stdout, stderr=stderr,
                                                      exit=deadline_probe.returncode)
                    check("suspended workers recover and retain late commits safely", deadline_probe.returncode == 0)
                status, body = request(a, "POST", "/api/decrypt", admin, dict(associated, blob=deadline_blob))
                check("resumed call returns only committed exact plaintext or retained denial",
                      (status == 200 and body.get("plaintext") == plaintext) or (status == 400 and "plaintext" not in body))
                status, body = request(b, "POST", "/api/decrypt", admin, dict(associated, blob=deadline_blob))
                check("resumed message remains denied on the other process", status == 400 and "plaintext" not in body)
                process_a.kill()
                process_a.wait(timeout=5)
                process_b.kill()
                process_b.wait(timeout=5)
            with server_process(str(api), second, env) as (b, _):
                status, body = request(b, "POST", "/api/decrypt", admin, payload)
                check("API hard restart retains shared replay denial", status == 400 and "plaintext" not in body)
            startup_refuses([], second, "Enrolled PostgreSQL replay store cannot switch replay providers",
                            dict(env, CITADEL_REPLAY_STORE="file"))
            different = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-different")
            initialized = subprocess.run([str(api), "--init-postgres-replay"], env=different, capture_output=True)
            check("separate replay namespace initialized", initialized.returncode == 0)
            startup_refuses([], second, "PostgreSQL replay deployment identity differs", different)
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c", "CREATE DATABASE replacement")
            replacement = dict(env, CITADEL_POSTGRES_URL=connection.replace("dbname=postgres", "dbname=replacement"))
            initialized = subprocess.run([str(api), "--init-postgres-replay"], env=replacement, capture_output=True)
            check("replacement database initialized with a different authority", initialized.returncode == 0)
            startup_refuses([], second, "PostgreSQL replay deployment identity differs", replacement)
            unbound = Path(temporary) / "unbound-copy"
            shutil.copytree(second, unbound)
            (unbound / "postgres-replay-binding.json").unlink()
            startup_refuses([], unbound, "PostgreSQL replay cannot enroll an existing unbound file deployment")
            legacy = Path(temporary) / "previous-file-profile"
            shutil.copytree(unbound, legacy)
            with server_process(str(api), legacy, dict(env, CITADEL_REPLAY_STORE="file")) as (legacy_port, _):
                status, body = request(legacy_port, "POST", "/api/decrypt", admin, payload)
                check("legacy file profile consumes exact fixture before migration attempt",
                      status == 200 and body.get("plaintext") == plaintext)
            startup_refuses([], legacy, "PostgreSQL replay cannot enroll an existing unbound file deployment")
            probe_env = dict(env, CITADEL_POSTGRES_REPLAY_NAMESPACE=name + "-probe")
            initialized = subprocess.run([str(api), "--init-postgres-replay"], env=probe_env, capture_output=True)
            check("separate probe namespace initialized", initialized.returncode == 0)
            probe_result = subprocess.run([str(probe)], env=probe_env,
                                          capture_output=True, text=True, timeout=30)
            results["owned_claim_probe"] = dict(exit=probe_result.returncode, stdout=probe_result.stdout,
                                                stderr=probe_result.stderr.replace(password, "[password]"))
            check("owner fencing expiry namespace and Tokio probe passes", probe_result.returncode == 0)
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                   "UPDATE citadel_state.schema_version SET version=2 WHERE component='replay'")
            startup_refuses([], second, "unsupported PostgreSQL replay schema version")
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                   "UPDATE citadel_state.schema_version SET version=1 WHERE component='replay'; "
                   "ALTER TABLE citadel_state.replay_claims RENAME TO retained_replay_claims")
            startup_refuses([], second, "PostgreSQL replay claims unavailable")
            startup_refuses(["--init-postgres-replay"], second, "PostgreSQL replay claims unavailable")
            preserved = docker("exec", name, "psql", "-U", "postgres", "-At", "-c",
                               "SELECT to_regclass('citadel_state.replay_claims') IS NULL")
            check("startup and initialization never recreate missing claim history", preserved == "t")
            docker("exec", name, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                   "ALTER TABLE citadel_state.retained_replay_claims RENAME TO replay_claims")
            with server_process(str(api), second, env) as (b, _):
                status, body = request(b, "POST", "/api/decrypt", admin, payload)
                check("restored schema retains acknowledged replay denial", status == 400 and "plaintext" not in body)
        results["result"] = "PASS"
    except Exception as error:
        results["error"] = str(error).replace(password, "[password]")
        raise
    finally:
        if created:
            results["database_removed"] = subprocess.run(["docker", "rm", "--force", name],
                                                         capture_output=True).returncode == 0
        results["finished_utc"] = datetime.now(timezone.utc).isoformat()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("probe", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.api.resolve(), args.probe.resolve(), args.output)
