"""Real API replicas share bounded request windows and retain charges on restart."""
import argparse
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from postgres_credential_services import DockerPostgres
from replica_revocation import request, server_process


def run(api, root):
    root.mkdir(parents=True)
    checks = []
    receipt = {"result": "FAIL", "checks": checks,
               "api_sha256": hashlib.sha256(api.read_bytes()).hexdigest(),
               "scope": "Two API processes on one Linux host and disposable PostgreSQL"}

    def check(name, value):
        checks.append({"check": name, "passed": bool(value)})
        assert value, name

    password = secrets.token_hex(24)
    service = DockerPostgres("citadel-windows-" + secrets.token_hex(5), password)
    env = {key: value for key, value in os.environ.items() if not key.startswith("CITADEL_")}
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REPLAY_STORE="postgres", CITADEL_RATE_LIMIT_RPS="10000",
               CITADEL_RATE_LIMIT_BURST="10000")
    first, second = root / "first", root / "second"

    def command(flag, configuration, expected=0):
        result = subprocess.run([str(api), flag], env=configuration, capture_output=True, timeout=20)
        check(flag + " expected exit " + str(expected), result.returncode == expected)

    def call(port, token, expected=200):
        status, body = request(port, "GET", "/api/keys", token)
        receipt.setdefault("responses", []).append({"status": status, "expected": expected})
        check("HTTP status " + str(expected), status == expected)
        return body

    try:
        receipt["database_image"] = service.provenance()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        service.start(port)
        deadline = time.monotonic() + 40
        while not service.ready():
            assert time.monotonic() < deadline
            time.sleep(.1)
        env.update(CITADEL_POSTGRES_URL=f"host=127.0.0.1 port={port} user=postgres password={password} dbname=postgres",
                   CITADEL_POSTGRES_REPLAY_NAMESPACE=secrets.token_hex(12))
        command("--init-postgres-replay", env)
        with server_process(str(api), first, env) as (port, _):
            status, domain = request(port, "POST", "/api/keys", admin,
                                     {"name": "window root", "key_type": "Root"})
            check("create root", status == 201)
            root_id = domain["key_id"]
            check("activate root", request(port, "POST", f"/api/keys/{root_id}/activate", admin, {})[0] == 200)
            status, domain = request(port, "POST", "/api/keys", admin,
                                     {"name": "window domain", "key_type": "Domain", "parent_id": root_id})
            check("create domain", status == 201)
            domain_id = domain["key_id"]
            check("activate domain", request(port, "POST", f"/api/keys/{domain_id}/activate", admin, {})[0] == 200)
            credentials = []
            for name in ("a-one", "a-two", "b", "unassigned"):
                status, credential = request(port, "POST", "/api/auth/keys", admin,
                                             {"name": name, "scopes": ["read"], "allowed_domains": [domain_id]})
                check("create " + name, status == 201)
                credentials.append(credential)
        (first / "api-keys.json").rename(root / "credentials.json")
        shutil.copytree(first, second)
        env["CITADEL_API_KEYS_PATH"] = str(root / "credentials.json")
        configuration = [
            {"tenant": "operator", "window_seconds": 30, "max_requests": 1000, "credentials": ["ck_bootstrap"]},
            {"tenant": "a", "window_seconds": 30, "max_requests": 5, "credentials": [key["key_id"] for key in credentials[:2]]},
            {"tenant": "b", "window_seconds": 30, "max_requests": 2, "credentials": [credentials[2]["key_id"]]},
        ]
        env["CITADEL_TENANT_WINDOWS_JSON"] = json.dumps(configuration)
        envs = [dict(env, CITADEL_DATA_DIR=str(directory)) for directory in (first, second)]
        for configuration_env in envs:
            command("--init-postgres-tenant-windows", configuration_env)

        def epoch():
            return int(service.sql("SELECT floor(extract(epoch FROM clock_timestamp())/30)::bigint"))

        # Begin near the start of a real database-clock window, retaining all waits.
        window = epoch()
        while epoch() == window:
            time.sleep(.1)
        initial_window = epoch()
        receipt["initial_database_window"] = initial_window
        with contextlib.ExitStack() as stack:
            replicas = [stack.enter_context(server_process(str(api), directory, configuration_env))
                        for directory, configuration_env in zip((first, second), envs)]
            ports = [replica[0] for replica in replicas]

            def attempt(index):
                return request(ports[index % 2], "GET", "/api/keys", credentials[index % 2]["api_key"])[0]

            with ThreadPoolExecutor(max_workers=6) as pool:
                statuses = list(pool.map(attempt, range(12)))
            receipt["concurrent_statuses"] = statuses
            check("twelve requests across two credentials and replicas admit exactly five", statuses.count(200) == 5 and statuses.count(429) == 7)
            call(ports[1], credentials[2]["api_key"])
            call(ports[0], credentials[2]["api_key"])
            call(ports[1], credentials[2]["api_key"], 429)
            call(ports[0], credentials[3]["api_key"], 403)
            call(ports[0], "invalid", 401)
            check("fixed database row count", service.sql("SELECT count(*) FROM citadel_state.tenant_windows") == "3")
            check("liveness remains available", request(ports[0], "GET", "/health", "")[0] == 200)
            check("campaign stayed within initial window", epoch() == initial_window)
        # Both executables and configuration remain fixed across the restart.
        for configuration_env in envs:
            command("--init-postgres-tenant-windows", configuration_env)
        with server_process(str(api), first, envs[0]) as (port, _):
            call(port, credentials[0]["api_key"], 429)
            check("restart and repeated init preserve window", epoch() == initial_window)
            service.pause()
            try:
                call(port, admin, 503)
                check("health remains available during database pause", request(port, "GET", "/health", "")[0] == 200)
            finally:
                service.resume()
            before_rollover = epoch()
            while epoch() == before_rollover:
                time.sleep(.1)
            receipt["rollover_database_window"] = epoch()
            call(port, credentials[0]["api_key"])
            check("first charge after real rollover is one", service.sql("SELECT used FROM citadel_state.tenant_windows WHERE tenant='a'") == "1")
        omitted = dict(envs[0], CITADEL_PORT="0")
        omitted.pop("CITADEL_TENANT_WINDOWS_JSON")
        result = subprocess.run([str(api)], env=omitted, capture_output=True, timeout=15)
        check("enrolled replica refuses omitted windows configuration", result.returncode != 0)
        binding = first / "tenant-windows.binding.json"
        saved = first / "tenant-windows.binding.saved"
        binding.rename(saved)
        try:
            binding.symlink_to(first / "missing-binding-target")
            result = subprocess.run([str(api)], env=omitted, capture_output=True, timeout=15)
            check("broken enrollment symlink cannot disable tenant windows", result.returncode != 0)
        finally:
            binding.unlink()
            saved.rename(binding)
        changed = json.loads(env["CITADEL_TENANT_WINDOWS_JSON"])
        changed[1]["max_requests"] = 999
        conflict = dict(envs[0], CITADEL_TENANT_WINDOWS_JSON=json.dumps(changed), CITADEL_PORT="0")
        command("--init-postgres-tenant-windows", conflict, 1)
        result = subprocess.run([str(api)], env=conflict, capture_output=True, timeout=15)
        check("different replica configuration refused at startup", result.returncode != 0)
        check("conflicting configuration preserves charged count", service.sql("SELECT used FROM citadel_state.tenant_windows WHERE tenant='a'") == "1")
        # Deleting a row is an outage, and retrying init must not reset its budget.
        service.sql("DELETE FROM citadel_state.tenant_windows WHERE tenant='a'")
        command("--init-postgres-tenant-windows", envs[0], 1)
        check("missing row was not recreated", service.sql("SELECT count(*) FROM citadel_state.tenant_windows WHERE tenant='a'") == "0")
        receipt["result"] = "PASS"
        return receipt
    finally:
        receipt["cleanup_success"] = service.close()
        (root / "report.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.api.resolve(), args.output.resolve())
