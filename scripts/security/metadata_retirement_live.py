"""Exercise native file-store metadata retirement through real HTTP and restart."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from replica_revocation import request, server


def run(api, cli, root):
    token = secrets.token_hex(32)
    master = secrets.token_bytes(32)
    data = root / "data"
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_DATA_DIR=str(data), CITADEL_MASTER_KEY=master.hex(),
               CITADEL_ENABLE_METADATA_RETIREMENT="1",
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest())
    for name, var in (("checkpoint", "CITADEL_CHECKPOINT_DIR"), ("journal", "CITADEL_REVOCATION_DIR")):
        path = root / name
        path.mkdir()
        env[var] = str(path)
    subprocess.run([cli, "backup", "init-revocations"], env=env, check=True, capture_output=True)
    checks = []

    def call(method, path, body=None, expected=200, credential=token):
        status, value = request(port, method, path, credential, body)
        if status != expected:
            raise ValueError(f"{method} {path} returned {status}, expected {expected}: {value}")
        checks.append([method, path, status])
        return value

    with server(api, data, env) as port:
        parent = None
        for purpose in ("Root", "Domain", "KeyEncrypting", "DataEncrypting"):
            body = {"name": "retirement-test", "key_type": purpose}
            if parent:
                body["parent_id"] = parent
            parent = call("POST", "/api/keys", body, 201)["key_id"]
            if purpose == "Domain":
                domain = parent
            call("POST", f"/api/keys/{parent}/activate", {})
        key = parent
        key_file = data / "keys" / (key + ".json")
        stale_metadata = key_file.read_bytes()
        live = f"/api/keys/{key}"
        base = f"/api/v2/kms/keys/{key}"
        inventory = base + "/retention"
        retirement = base + "/retirement"
        read_only = call("POST", "/api/auth/keys", {"name": "auditor", "scopes": ["read"], "allowed_domains": [domain]}, 201)["api_key"]
        enroll = {"action": "enroll", "inventory_id": "invoice-archive", "declared_complete": True}
        call("POST", inventory, enroll, 403, read_only)
        call("POST", inventory, enroll)
        backup_ref = {"action": "retain", "reference_id": "invoice-backup", "kind": "backup",
                      "content_sha256": hashlib.sha256(b"archived invoice fixture").hexdigest(),
                      "key_versions": [1], "expected_revision": 1}
        hold = call("POST", inventory, backup_ref)
        assert hold["inventory"]["references"]["invoice-backup"]["active"]
        call("POST", live + "/revoke", {"reason": "fixture retirement"})
        call("POST", live + "/destroy", {}, 400)
        release = {"action": "release", "reference_id": "invoice-backup",
                   "evidence_sha256": hashlib.sha256(b"archive disposal receipt").hexdigest(),
                   "expected_revision": 2}
        released = call("POST", inventory, release)
        assert not released["inventory"]["references"]["invoice-backup"]["active"]
        call("POST", live + "/destroy", {})
        current = call("GET", retirement)
        operation = {"operation_id": "retire-001", "expected_revision": current["primary_revision"],
                     "inventory_revision": 3}
        call("POST", retirement, dict(operation, inventory_revision=2), 409)
        receipt = call("POST", retirement, operation)
        assert receipt["retirement"]["operation_id"] == "retire-001"
        assert call("POST", retirement, operation) == receipt
    with server(api, data, env) as port:
        saved = call("GET", retirement)
        assert saved["state"] == "Destroyed" and saved["retirement"] == receipt["retirement"]
        assert call("POST", retirement, operation) == receipt
        call("POST", retirement, dict(operation, operation_id="other"), 409)
    restore_checks = []
    for case in ("stale", "missing"):
        if case == "stale":
            key_file.write_bytes(stale_metadata)
        else:
            key_file.unlink(missing_ok=True)
        inspect = subprocess.run([cli, "--output", "json", "key", "inspect", key],
                                 env=env, capture_output=True, text=True, check=True)
        projected = json.loads(inspect.stdout)
        assert projected["state"] == "Destroyed" and projected["retirement"] == receipt["retirement"]
        with server(api, data, env) as port:
            saved = call("GET", retirement)
            assert saved["state"] == "Destroyed" and saved["retirement"] == receipt["retirement"]
            call("POST", live + "/activate", {}, 400)
        restore_checks.append(case)
    return {"result": "PASS", "http_checks": checks, "receipt": receipt, "restore_checks": restore_checks,
            "api_sha256": hashlib.sha256(Path(api).read_bytes()).hexdigest(),
            "cli_sha256": hashlib.sha256(Path(cli).read_bytes()).hexdigest()}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    with tempfile.TemporaryDirectory() as tmp:
        result = run(sys.argv[1], sys.argv[2], Path(tmp))
    Path(sys.argv[3]).write_text(json.dumps(result, indent=2) + "\n")
