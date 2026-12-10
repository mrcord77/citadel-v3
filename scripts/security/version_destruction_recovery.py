"""Exercise delayed native-version destruction through real disposable HTTP services.

The due execution phase uses an explicitly rebased persisted clock fixture while
services are stopped. It does not claim a 24-hour elapsed-wall-clock experiment.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from replica_revocation import request, server_process


def exercise(api, cli, output):
    checks = []
    response_samples = []

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        checks.append(label)
        print("PASS", label, flush=True)

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        data, journal, checkpoint = (root / name for name in ("data", "journal", "checkpoint"))
        for directory in (data, journal, checkpoint):
            directory.mkdir()
        credential_mount = root / "credential-mount"
        credential_mount.mkdir()
        master, admin = secrets.token_bytes(32), secrets.token_hex(24)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
        env.update(CITADEL_ENV="production", CITADEL_MASTER_KEY=master.hex(),
                   CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
                   CITADEL_REPLAY_STORE="file", CITADEL_RATE_LIMIT_BURST="10000",
                   CITADEL_ENABLE_VERSION_DESTRUCTION="1", CITADEL_REVOCATION_DIR=str(journal),
                   CITADEL_CHECKPOINT_DIR=str(checkpoint), CITADEL_API_KEYS_PATH=str(credential_mount / "credentials.json"))
        subprocess.run([cli, "backup", "init-revocations"],
                       env=dict(env, CITADEL_DATA_DIR=str(data)), check=True, stdout=subprocess.DEVNULL)
        bootstrap_env = dict(env)
        del bootstrap_env["CITADEL_API_KEYS_PATH"]
        with server_process(api, data, bootstrap_env):
            pass
        (data / "api-keys.json").rename(credential_mount / "credentials.json")

        def call(method, path, payload=None, expected=200, token=admin):
            status, body = request(port, method, path, token, payload)
            check(method + " " + path + " returns " + str(expected), status == expected)
            if status == 200 and path.endswith("/destruction"):
                response_samples.append(body)
            return body

        def action(kind, **extra):
            return dict(action=kind, operation_id="destroy-old", scheduled_revision=scheduled_revision, **extra)

        with server_process(api, data, env) as (port, process):
            parent = None
            for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
                spec = dict(name="destruction-" + kind, key_type=kind)
                if parent:
                    spec["parent_id"] = parent
                parent = call("POST", "/api/keys", spec, 201)["key_id"]
                call("POST", f"/api/keys/{parent}/activate", {})
                if kind == "Domain":
                    domain = parent
            key = parent
            kms = f"/api/v2/kms/keys/{key}"
            endpoint = kms + "/versions/1/destruction"
            seal = f"/api/v1/keys/{key}/records/invoice/encrypt"
            read = "/api/v1/records/invoice/decrypt"
            binding = dict(aad="invoice", context="destruction-lifecycle")
            invoice = "original paid invoice " + secrets.token_hex(16)
            check("new version has no destruction request", call("GET", endpoint)["destruction"] is None)
            old = call("POST", seal, dict(binding, plaintext=invoice))
            call("POST", kms + "/rotate", dict(expected_revision=0))
            newer = call("POST", seal, dict(binding, plaintext="second invoice"))
            manager = call("POST", "/api/auth/keys", dict(name="separate approver", scopes=["manage", "read"],
                           allowed_domains=[domain]), 201)
            reader = call("POST", "/api/auth/keys", dict(name="reader", scopes=["read"], allowed_domains=[domain]), 201)
            deadline = datetime.now(timezone.utc) + timedelta(days=1, minutes=10)
            schedule = dict(action="schedule", operation_id="restore-first", expected_revision=1,
                            destroy_at=deadline.isoformat(), retention_clearance_id="clearance-restore")
            call("POST", endpoint, schedule, 403, reader["api_key"])
            call("POST", endpoint, dict(schedule, destroy_at=datetime.now(timezone.utc).isoformat()), 409)
            initial = call("POST", endpoint, schedule)["destruction"]
            scheduled_revision = initial["scheduled_revision"]
            check("schedule disables old version", call("GET", kms + "/versions/1")["disabled"])
            call("POST", read, dict(binding, blob=old), 400)
            call("POST", kms + "/versions/1/state", dict(disabled=False, expected_revision=scheduled_revision), 409)
            restore = dict(action="restore", operation_id="restore-first", scheduled_revision=scheduled_revision)
            call("POST", endpoint, restore)
            check("restoration leaves version disabled", call("GET", kms + "/versions/1")["disabled"])
            current = call("GET", kms + "/primary")["primary_revision"]
            call("POST", kms + "/versions/1/state", dict(disabled=False, expected_revision=current))
            check("explicit re-enable recovers exact old invoice", call("POST", read, dict(binding, blob=old))["plaintext"] == invoice)
            current = call("GET", kms + "/primary")["primary_revision"]
            schedule = dict(action="schedule", operation_id="destroy-old", expected_revision=current,
                            destroy_at=deadline.isoformat(), retention_clearance_id="clearance-destroy")
            accepted = call("POST", endpoint, schedule)
            scheduled_revision = accepted["destruction"]["scheduled_revision"]
            check("exact schedule replay returns retained receipt", call("POST", endpoint, schedule) == accepted)
            clearance = dict(retention_clearance_id="clearance-destroy", retained_dependencies_cleared=True)
            call("POST", endpoint, action("approve", **clearance), 409)
            call("POST", endpoint, action("approve", **dict(clearance, retained_dependencies_cleared=False)), 409, manager["api_key"])
            call("POST", endpoint, action("approve", **clearance), token=manager["api_key"])
            call("POST", endpoint, action("execute", **clearance), 409)
            check("new sibling invoice survives pending destruction", call("POST", read, dict(binding, blob=newer))["plaintext"] == "second invoice")
            before_outage = hashlib.sha256((data / "keys" / (key + ".json")).read_bytes()).hexdigest()
            hidden = root / "offline-credentials"
            credential_mount.rename(hidden)
            try:
                call("POST", endpoint, action("execute", **clearance), 503)
                check("credential outage preserves exact disabled metadata", hashlib.sha256((data / "keys" / (key + ".json")).read_bytes()).hexdigest() == before_outage)
            finally:
                hidden.rename(credential_mount)
            hidden_checkpoint = root / "offline-checkpoint"
            checkpoint.rename(hidden_checkpoint)
            try:
                call("POST", endpoint, action("execute", **clearance), 503)
                check("checkpoint outage preserves exact disabled metadata", hashlib.sha256((data / "keys" / (key + ".json")).read_bytes()).hexdigest() == before_outage)
            finally:
                hidden_checkpoint.rename(checkpoint)
            process.kill()
            process.wait(timeout=10)

        # Explicitly simulate persisted due times. Secret bytes, version numbers,
        # identities, clearance IDs and authority records are left unchanged.
        metadata = data / "keys" / (key + ".json")
        persisted = json.loads(metadata.read_text())
        job = persisted["destruction_schedules"]["1"]
        check("approval persists across abrupt exit", job["status"] == "approved")
        job["requested_at"] = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        job["destroy_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        metadata.write_text(json.dumps(persisted))
        stale = root / "stale-data"
        shutil.copytree(data, stale)
        with server_process(api, data, env) as (port, _):
            call("POST", endpoint, action("restore"), 409)
            result = call("POST", endpoint, action("execute", **clearance))
            check("due execution publishes destroyed receipt", result["destruction"]["status"] == "destroyed")
            check("execution retry repeats result", call("POST", endpoint, action("execute", **clearance)) == result)
            call("POST", read, dict(binding, blob=old), 400)
            check("sibling decrypt remains exact after destruction", call("POST", read, dict(binding, blob=newer))["plaintext"] == "second invoice")
        with server_process(api, stale, env) as (port, _):
            call("POST", read, dict(binding, blob=old), 400)
            check("stale restored sibling still decrypts exactly", call("POST", read, dict(binding, blob=newer))["plaintext"] == "second invoice")
            call("POST", kms + "/versions/1/state", dict(disabled=False, expected_revision=scheduled_revision), 409)
            recovered = call("POST", endpoint, action("execute", **clearance))
            check("independent destroyed-version denial survives stale data", recovered["destruction"]["status"] == "destroyed")
            stored = json.loads((stale / "keys" / (key + ".json")).read_text())
            check("retry cleans retained old native material from restored metadata", stored["versions"][0]["secret_key_hex"] == "DESTROYED")
            call("DELETE", "/api/auth/keys/" + manager["key_id"])
            call("POST", endpoint, action("execute", **clearance), 403)
        with server_process(api, data, dict(env, CITADEL_ENABLE_VERSION_DESTRUCTION="0")) as (port, _):
            call("GET", endpoint, expected=404)

    receipt = dict(result="PASS", checks=checks, response_samples=response_samples, api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                   cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
                   deadline_evidence="Native injected clocks plus explicitly rebased stopped HTTP fixture; no 24-hour wall-clock wait",
                   scope="Native leaf material on one Linux host; retained-copy clearance is operator-supplied")
    if output:
        output.write_text(json.dumps(receipt, indent=2) + "\n")
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api", type=Path)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    exercise(args.api.resolve(), args.cli.resolve(), args.output)
