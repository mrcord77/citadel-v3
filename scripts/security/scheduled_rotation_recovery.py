"""Check one scheduled rotation through two abrupt service exits using disposable keys."""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import time

from replica_revocation import request, server_process


def exercise(binary, directory):
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_ENABLE_SCHEDULED_ROTATION="1", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_REPLAY_STORE="file", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())

    def call(method, path, body=None, expected=200, token=admin):
        status, result = request(port, method, path, token, body)
        assert status == expected, (method, path, status, expected)
        return result

    with server_process(binary, directory, env) as (port, process):
        parent = None
        for kind in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            spec = {"name": "schedule-" + kind, "key_type": kind}
            if parent:
                spec["parent_id"] = parent
            parent = call("POST", "/api/keys", spec, 201)["key_id"]
            call("POST", f"/api/keys/{parent}/activate", {})
            if kind == "Domain":
                domain = parent
            elif kind == "KeyEncrypting":
                wrapping_key = parent
        kms = f"/api/v2/kms/keys/{parent}"
        seal = f"/api/v1/keys/{parent}/records/invoice/encrypt"
        read = "/api/v1/records/invoice/decrypt"
        binding = {"aad": "invoice", "context": "rotation-restart"}
        invoice = "Paid in full " + secrets.token_hex(16)
        before = call("POST", seal, dict(binding, plaintext=invoice))
        revision = call("GET", kms + "/primary")["primary_revision"]
        reader = call("POST", "/api/auth/keys", {"name": "reader", "scopes": ["read"],
                      "allowed_domains": [domain]}, 201)["api_key"]
        manager = call("POST", "/api/auth/keys", {"name": "schedule manager", "scopes": ["manage", "read"],
                       "allowed_domains": [domain]}, 201)
        sibling = call("POST", "/api/keys", {"name": "revoked-owner", "key_type": "DataEncrypting",
                       "parent_id": wrapping_key}, 201)["key_id"]
        call("POST", f"/api/keys/{sibling}/activate", {})
        sibling_kms = f"/api/v2/kms/keys/{sibling}"
        sibling_primary = call("GET", sibling_kms + "/primary")
        due = int(time.time()) + 6
        schedule = {"operation_id": secrets.token_hex(16), "expected_revision": revision,
                    "rotate_at": datetime.fromtimestamp(due, timezone.utc).isoformat()}
        job = kms + "/rotation-schedule"
        call("POST", job, schedule, expected=403, token=reader)
        # Close after the server accepts the submission, without consuming its receipt.
        connection = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            connection.request("POST", job, json.dumps(schedule), headers={
                "Authorization": "Bearer " + admin, "Content-Type": "application/json"})
            with connection.getresponse() as response:
                assert response.status == 200
        finally:
            connection.close()
        acceptance = call("POST", job, schedule)
        assert acceptance["schedule"]["status"] == "pending"
        assert call("POST", job, schedule) == acceptance
        call("POST", job, dict(schedule, expected_revision=revision + 1), expected=409)
        other = dict(schedule, operation_id=secrets.token_hex(16),
                     expected_revision=sibling_primary["primary_revision"])
        call("POST", sibling_kms + "/rotation-schedule", other, token=manager["api_key"])
        call("DELETE", "/api/auth/keys/" + manager["key_id"])
        assert call("GET", kms + "/primary")["version"] == before["key_version"]
        process.kill()
        process.wait(timeout=10)
    time.sleep(max(0, due + 1 - time.time()))

    with server_process(binary, directory, dict(env, CITADEL_ENABLE_SCHEDULED_ROTATION="0")) as (port, _):
        call("GET", job, expected=404)
        assert call("GET", kms + "/primary")["version"] == before["key_version"]

    with server_process(binary, directory, env) as (port, process):
        deadline = time.monotonic() + 80
        while call("GET", kms + "/primary")["version"] == before["key_version"]:
            if time.monotonic() > deadline:
                raise RuntimeError("The accepted rotation did not run after restart")
            time.sleep(0.3)
        after = call("POST", seal, dict(binding, plaintext="Next invoice"))
        assert after["key_version"] == before["key_version"] + 1
        assert call("POST", read, dict(binding, blob=before))["plaintext"] == invoice
        result = call("GET", job)
        assert result["schedule"]["status"] == "completed"
        assert result["schedule"]["result_version"] == after["key_version"]
        assert call("POST", job, schedule) == result
        while call("GET", sibling_kms + "/rotation-schedule")["schedule"]["status"] == "pending":
            if time.monotonic() > deadline:
                raise RuntimeError("Revoked scheduler credential did not reach a terminal outcome")
            time.sleep(0.3)
        assert call("GET", sibling_kms + "/rotation-schedule")["schedule"]["status"] == "blocked"
        process.kill()
        process.wait(timeout=10)
    with server_process(binary, directory, env) as (port, _):
        versions = call("GET", kms + "/versions")["versions"]
        assert [v["version"] for v in versions] == [before["key_version"], after["key_version"]]
        assert call("GET", sibling_kms + "/primary")["version"] == sibling_primary["version"]
        assert len(call("GET", sibling_kms + "/versions")["versions"]) == 1
        assert call("GET", job) == result
        assert call("POST", read, dict(binding, blob=after))["plaintext"] == "Next invoice"
        print("PASS duplicate scheduling, revoked manager blocked, historical invoice recovered,"
              " and two durable versions after second restart", flush=True)
        next_job = dict(schedule, operation_id=secrets.token_hex(16),
                        expected_revision=result["schedule"]["result_revision"])
        call("POST", job, next_job)
        call("POST", job, schedule, expected=409)
        deadline = time.monotonic() + 20
        while call("GET", job)["schedule"]["status"] == "pending":
            if time.monotonic() > deadline:
                raise RuntimeError("New due job did not execute while the service stayed online")
            time.sleep(0.3)
        outcome = call("GET", job)["schedule"]
        assert (outcome["status"], outcome["result_version"]) == ("completed", after["key_version"] + 1)
        assert call("POST", read, dict(binding, blob=before))["plaintext"] == invoice
        print("PASS online scheduling, stale submission rejected, original invoice still readable")

    # Use an independently mounted credential directory for the outage rehearsal.
    authority = directory / "credential-mount"
    authority.mkdir(mode=0o700)
    credentials = authority / "api-keys.json"
    shutil.copyfile(directory / "api-keys.json", credentials)
    credentials.chmod(0o600)
    with server_process(binary, directory, dict(env, CITADEL_API_KEYS_PATH=str(credentials))) as (port, _):
        due = int(time.time()) + 4
        outage_job = dict(schedule, operation_id=secrets.token_hex(16),
                          expected_revision=outcome["result_revision"],
                          rotate_at=datetime.fromtimestamp(due, timezone.utc).isoformat())
        call("POST", job, outage_job)
        hidden = directory / "offline-credentials"
        authority.rename(hidden)
        try:
            call("GET", job, expected=503)
            time.sleep(max(0, due + 2 - time.time()))
            # Check only job state and current version; never log stored key material.
            snapshot = json.loads((directory / "keys" / (parent + ".json")).read_text())
            assert snapshot["rotation_schedule"]["status"] == "pending"
            assert snapshot["current_version"] == outcome["result_version"]
        finally:
            hidden.rename(authority)
        deadline = time.monotonic() + 20
        while call("GET", job)["schedule"]["status"] == "pending":
            if time.monotonic() > deadline:
                raise RuntimeError("Job did not resume after credential authority returned")
            time.sleep(0.3)
        resumed = call("GET", job)["schedule"]
        assert (resumed["status"], resumed["result_version"]) == ("completed", outcome["result_version"] + 1)
        assert call("POST", read, dict(binding, blob=before))["plaintext"] == invoice
        print("PASS due job stayed pending during authority outage and resumed once on recovery")
        cancel = job + "/cancel"
        call("POST", cancel, {"operation_id": resumed["operation_id"],
                              "scheduled_revision": resumed["scheduled_revision"]}, expected=409)
        deadline_at = int(time.time()) + 4
        body = dict(operation_id=secrets.token_hex(16), expected_revision=resumed["result_revision"],
                    rotate_at=datetime.fromtimestamp(deadline_at, timezone.utc).isoformat())
        pending = call("POST", job, body)["schedule"]
        request_id = dict(operation_id=body["operation_id"], scheduled_revision=pending["scheduled_revision"])
        call("POST", cancel, request_id, token=reader, expected=403)
        call("POST", cancel, dict(request_id, scheduled_revision=request_id["scheduled_revision"]-1), expected=409)
        cancelled = call("POST", cancel, request_id)["schedule"]
        assert cancelled["status"] == "cancelled" and cancelled["result_version"] is None
        assert cancelled["result_revision"] == pending["scheduled_revision"] + 1
        assert call("POST", cancel, request_id)["schedule"] == cancelled
    time.sleep(max(0, deadline_at + 1 - time.time()))
    with server_process(binary, directory, dict(env, CITADEL_API_KEYS_PATH=str(credentials))) as (port, _):
        assert call("GET", job)["schedule"] == cancelled
        assert call("GET", kms + "/primary")["version"] == resumed["result_version"]
        assert call("POST", read, dict(binding, blob=before))["plaintext"] == invoice
        print("PASS cancellation survived deadline and restart; duplicate and stale calls preserved the primary")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        exercise(args.binary.resolve(), Path(tmp))
