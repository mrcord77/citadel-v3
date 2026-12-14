"""Exercise the explicit core native PostgreSQL profile through two real APIs."""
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
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from postgres_credential_services import DockerPostgres
from replica_revocation import server_process


def request(port, method, path, token, payload=None):
    outgoing = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        data=None if payload is None else json.dumps(payload).encode(),
    )
    try:
        response = urllib.request.urlopen(outgoing, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            body = json.loads(raw or b"null")
        except json.JSONDecodeError:
            body = {"raw_response": raw.decode(errors="replace")}
        return response.status, body


def run(api, cli, output):
    output.mkdir(parents=True)
    checks = []
    report = {
        "result": "FAIL",
        "scope": "Two API processes, shared native core keys and credentials, one disposable PostgreSQL primary",
        "api_sha256": hashlib.sha256(api.read_bytes()).hexdigest(),
        "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
        "checks": checks,
        "responses": [],
    }
    password = secrets.token_hex(24)
    service = DockerPostgres("citadel-native-api-" + secrets.token_hex(5), password)

    def check(label, passed):
        checks.append({"check": label, "passed": bool(passed)})
        assert passed, label

    def command(arguments, env):
        completed = subprocess.run([str(api), *arguments], env=env, capture_output=True, timeout=30)
        report.setdefault("initialization", []).append({
            "operation": arguments[0], "exit": completed.returncode,
            "stderr": completed.stderr.decode(errors="replace").replace(password, "[password]"),
        })
        check(arguments[0] + " succeeds", completed.returncode == 0)

    admin = secrets.token_hex(24)

    def call(port, method, path, token=admin, payload=None, expected=200):
        status, body = request(port, method, path, token, payload)
        report["responses"].append({"method": method, "path": path, "status": status, "expected": expected})
        check(method + " " + path + " returns " + str(expected), status == expected)
        if status >= 400 and isinstance(body, dict):
            check("refused response withholds plaintext", "plaintext" not in body)
        return body

    try:
        report["database_image"] = service.provenance()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        service.start(port)
        deadline = time.monotonic() + 30
        while not service.ready():
            assert time.monotonic() < deadline, "PostgreSQL TCP readiness"
            time.sleep(.1)
        master = secrets.token_bytes(32)
        env = {key: value for key, value in os.environ.items() if not key.startswith("CITADEL_")}
        env.update(
            CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
            CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
            CITADEL_REPLAY_STORE="postgres", CITADEL_POSTGRES_REPLAY_NAMESPACE=secrets.token_hex(16),
            CITADEL_POSTGRES_URL=f"host=127.0.0.1 port={port} user=postgres password={password} dbname=postgres",
            CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="1000",
        )
        for directory, variable in [("journal", "CITADEL_REVOCATION_DIR"), ("denials", "CITADEL_CHECKPOINT_DIR")]:
            path = output / directory
            path.mkdir(mode=0o700)
            env[variable] = str(path)
        first, second = output / "first", output / "second"
        subprocess.run([str(cli), "backup", "init-revocations"], env=dict(env, CITADEL_DATA_DIR=str(first)), capture_output=True, check=True)
        command(["--init-postgres-replay"], env)
        # Bootstrap only an empty file store to obtain the existing credential seed format.
        # No file key or ciphertext is migrated into the PostgreSQL authority.
        with server_process(str(api), first, env):
            pass
        seed = output / "seed.json"
        shutil.copyfile(first / "api-keys.json", seed)
        second.mkdir()
        floor = output / "floor"
        floor.mkdir(mode=0o700)
        env.update(
            CITADEL_NATIVE_STORE="postgres", CITADEL_CREDENTIAL_STORE="postgres",
            CITADEL_POSTGRES_CREDENTIAL_CHECKPOINT=str(floor / "credentials.json"),
            CITADEL_POSTGRES_NATIVE_CHECKPOINT=str(floor / "native.json"),
        )
        configurations = []
        for directory in [first, second]:
            configuration = dict(env, CITADEL_DATA_DIR=str(directory), CITADEL_API_KEYS_PATH=str(output / (directory.name + "-credentials.json")))
            command(["--init-postgres-credentials", str(seed)], configuration)
            command(["--init-postgres-native"], configuration)
            configurations.append(configuration)

        for change in ["file", "unknown-mode", "wrong-master", "missing-floor", "missing-marker"]:
            rejected = dict(configurations[0], CITADEL_PORT="0")
            if change == "file":
                rejected["CITADEL_NATIVE_STORE"] = "file"
            if change == "unknown-mode":
                rejected["CITADEL_NATIVE_STORE"] = "unknown"
            if change == "wrong-master":
                rejected["CITADEL_MASTER_KEY"] = secrets.token_hex(32)
            if change == "missing-floor":
                rejected.pop("CITADEL_POSTGRES_NATIVE_CHECKPOINT")
            marker = first / "keys/.postgres-native-binding"
            held_marker = first / "keys/.postgres-native-binding.held"
            if change == "missing-marker":
                marker.rename(held_marker)
            try:
                completed = subprocess.run([str(api)], env=rejected, capture_output=True, timeout=20)
            finally:
                if change == "missing-marker":
                    held_marker.rename(marker)
            check("startup refuses " + change, completed.returncode != 0)
            (output / ("refused-" + change + ".log")).write_bytes(completed.stderr)

        service.sql("CREATE ROLE native_api_runtime LOGIN PASSWORD '" + password + "'; GRANT USAGE ON SCHEMA citadel_state TO native_api_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA citadel_state TO native_api_runtime; GRANT INSERT,UPDATE,DELETE ON citadel_state.replay_claims TO native_api_runtime; GRANT UPDATE(revision,payload) ON citadel_state.credential_authorities,citadel_state.native_key_authorities TO native_api_runtime")
        for configuration in configurations:
            configuration["CITADEL_POSTGRES_URL"] = configuration["CITADEL_POSTGRES_URL"].replace("user=postgres", "user=native_api_runtime")

        with contextlib.ExitStack() as stack:
            ports = [stack.enter_context(server_process(str(api), directory, configuration))[0] for directory, configuration in zip([first, second], configurations)]
            parent = None
            for kind in ["Root", "Domain", "KeyEncrypting", "DataEncrypting"]:
                specification = {"name": "shared-" + kind, "key_type": kind}
                if parent:
                    specification["parent_id"] = parent
                parent = call(ports[0], "POST", "/api/keys", payload=specification, expected=201)["key_id"]
                call(ports[1], "POST", f"/api/keys/{parent}/activate", payload={})
                if kind == "Domain":
                    domain = parent
                if kind == "KeyEncrypting":
                    kek = parent
            key = parent
            reader = call(ports[0], "POST", "/api/auth/keys", payload={"name": "reader", "scopes": ["record-read"], "allowed_domains": [domain]}, expected=201)
            survivor = call(ports[1], "POST", "/api/auth/keys", payload={"name": "survivor", "scopes": ["record-read"], "allowed_domains": [domain]}, expected=201)
            writer = call(ports[1], "POST", "/api/auth/keys", payload={"name": "writer", "scopes": ["record-write"], "allowed_domains": [domain]}, expected=201)
            original = "Synthetic invoice\x00 shared native authority \u00e9"
            blob = call(ports[0], "POST", f"/api/v1/keys/{key}/records/native-invoice/encrypt", writer["api_key"], {"plaintext": original, "aad": "invoice", "context": "native-api"})
            record = {"blob": blob, "aad": "invoice", "context": "native-api"}
            endpoint = "/api/v1/records/native-invoice/decrypt"

            def exact(port, token=survivor["api_key"]):
                check("exact original invoice recovered", call(port, "POST", endpoint, token, record)["plaintext"] == original)

            exact(ports[1], reader["api_key"])
            with ThreadPoolExecutor(max_workers=2) as workers:
                rotations = list(workers.map(lambda port: request(port, "POST", f"/api/v2/kms/keys/{key}/rotate", admin, {"expected_revision": 0}), ports))
            report["rotation_statuses"] = [status for status, _ in rotations]
            check("one concurrent rotation wins and one conflicts", sorted(report["rotation_statuses"]) == [200, 409])
            for port in ports:
                exact(port)
            control = call(ports[1], "POST", "/api/keys", payload={"name": "control", "key_type": "DataEncrypting", "parent_id": kek}, expected=201)["key_id"]
            call(ports[0], "POST", f"/api/keys/{control}/activate", payload={})
            control_blob = call(ports[1], "POST", f"/api/v1/keys/{control}/records/native-control/encrypt", writer["api_key"], {"plaintext": original, "aad": "invoice", "context": "native-api"})
            control_record = {"blob": control_blob, "aad": "invoice", "context": "native-api"}

            def control_exact(port):
                check("unrelated control invoice recovered", call(port, "POST", "/api/v1/records/native-control/decrypt", survivor["api_key"], control_record)["plaintext"] == original)

            stale_native = service.sql("SELECT revision::text || ' : ' || encode(payload,'hex') FROM citadel_state.native_key_authorities").split(" : ")
            call(ports[0], "DELETE", "/api/auth/keys/" + reader["key_id"])
            call(ports[1], "POST", endpoint, reader["api_key"], record, 401)
            call(ports[1], "POST", f"/api/keys/{key}/revoke", payload={"reason": "synthetic shared key withdrawal"})
            for port in ports:
                call(port, "POST", endpoint, survivor["api_key"], record, 400)
                control_exact(port)
            call(ports[0], "POST", "/api/keys", payload={"name": "unsupported", "key_type": "Signing", "parent_id": kek}, expected=409)
            call(ports[1], "POST", f"/api/keys/{control}/destroy", payload={}, expected=409)
            # Credentials remain available while only native authority is altered.
            raw = service.sql("SELECT encode(payload,'hex') FROM citadel_state.native_key_authorities")
            altered = json.loads(bytes.fromhex(raw))
            next(iter(altered.values()))["name"] = "same-generation-substitution"
            service.sql("UPDATE citadel_state.native_key_authorities SET payload=decode('" + json.dumps(altered).encode().hex() + "','hex')")
            call(ports[0], "GET", "/api/auth/whoami")
            status, body = request(ports[0], "POST", "/api/v1/records/native-control/decrypt", survivor["api_key"], control_record)
            report["native_substitution_status"] = status
            check("native substitution withholds original plaintext", status >= 400 and (not isinstance(body, dict) or "plaintext" not in body))
            call(ports[0], "GET", "/health", expected=503)
            service.sql("UPDATE citadel_state.native_key_authorities SET payload=decode('" + raw + "','hex')")
            control_exact(ports[1])
            current_native = service.sql("SELECT revision::text || ' : ' || encode(payload,'hex') FROM citadel_state.native_key_authorities").split(" : ")
            service.sql("UPDATE citadel_state.native_key_authorities SET revision=" + stale_native[0] + ",payload=decode('" + stale_native[1] + "','hex')")
            call(ports[0], "GET", "/api/auth/whoami")
            status, body = request(ports[0], "POST", endpoint, survivor["api_key"], record)
            report["stale_native_status"] = status
            check("stale native snapshot cannot return revoked plaintext", status >= 400 and (not isinstance(body, dict) or "plaintext" not in body))
            service.sql("UPDATE citadel_state.native_key_authorities SET revision=" + current_native[0] + ",payload=decode('" + current_native[1] + "','hex')")
            control_exact(ports[1])
            native_floor = Path(env["CITADEL_POSTGRES_NATIVE_CHECKPOINT"])
            held = native_floor.with_suffix(".held")
            native_floor.rename(held)
            try:
                call(ports[1], "GET", "/api/auth/whoami")
                status, body = request(ports[1], "POST", "/api/v1/records/native-control/decrypt", survivor["api_key"], control_record)
                report["missing_native_floor_status"] = status
                check("missing native floor withholds plaintext", status >= 400 and (not isinstance(body, dict) or "plaintext" not in body))
                call(ports[1], "GET", "/health", expected=503)
            finally:
                held.rename(native_floor)
            control_exact(ports[0])
        with server_process(str(api), second, configurations[1]) as (port, _):
            control_exact(port)
            call(port, "POST", endpoint, reader["api_key"], record, 401)
            call(port, "POST", endpoint, survivor["api_key"], record, 400)
            # Trigger a required audit append failure, then prove another replica
            # continues to recover the same untouched control record.
            audit = second / "citadel-audit.jsonl"
            held_audit = second / "citadel-audit.held"
            audit.rename(held_audit)
            audit.mkdir()
            try:
                call(port, "POST", "/api/v1/records/native-control/decrypt", survivor["api_key"], control_record, 503)
            finally:
                audit.rmdir()
                held_audit.rename(audit)
        with server_process(str(api), first, configurations[0]) as (port, _):
            control_exact(port)
        report["result"] = "PASS"
    except Exception as error:
        report["error"] = str(error).replace(password, "[password]")
        raise
    finally:
        report["database_removed"] = service.close()
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.api.resolve(), args.cli.resolve(), args.output.resolve())
