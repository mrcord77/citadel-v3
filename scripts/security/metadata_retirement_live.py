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
from datetime import datetime, timedelta, timezone

from replica_revocation import request, server


def run(api, cli, root, key_type="DataEncrypting"):
    digest_algorithm = {"EcdsaP256": "sha256", "EcdsaP384": "sha384", "EcdsaSecp256k1": "sha256"}.get(key_type)
    if key_type != "DataEncrypting" and digest_algorithm is None:
        raise ValueError("unsupported retirement rehearsal purpose")
    token = secrets.token_hex(32)
    master = secrets.token_bytes(32)
    data = root / "data"
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_DATA_DIR=str(data), CITADEL_MASTER_KEY=master.hex(),
               CITADEL_ENABLE_METADATA_RETIREMENT="1",
               CITADEL_ENABLE_VERSION_DESTRUCTION="1",
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest())
    for name, var in (("checkpoint", "CITADEL_CHECKPOINT_DIR"), ("journal", "CITADEL_REVOCATION_DIR")):
        path = root / name
        path.mkdir()
        env[var] = str(path)
    subprocess.run([cli, "backup", "init-revocations"], env=env, check=True, capture_output=True)
    checks = []

    def call(method, path, body=None, expected=200, credential=token):
        status, value = request(port, method, path, credential, body)
        accepted = expected if isinstance(expected, tuple) else (expected,)
        if status not in accepted:
            raise ValueError(f"{method} {path} returned {status}, expected {expected}: {value}")
        checks.append([method, path, status])
        return value

    with server(api, data, env) as port:
        parent = None
        for purpose in ("Root", "Domain", "KeyEncrypting", key_type):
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
        if digest_algorithm:
            message = b"retirement invoice\0\xffUSD"
            digest = {"digest_hex": hashlib.new(digest_algorithm, message).hexdigest()}
            public = call("GET", base + "/versions/1/public-key?format=spki-pem", credential=read_only)
            signed = call("POST", base + "/sign-digest", digest)
            (root / "public.pem").write_text(public["public_key_pem"])
            (root / "invoice").write_bytes(message)
            (root / "signature").write_bytes(bytes.fromhex(signed["signature_hex"]))
            subprocess.run(["openssl", "dgst", "-" + digest_algorithm, "-verify", str(root / "public.pem"),
                            "-signature", str(root / "signature"), str(root / "invoice")],
                           check=True, capture_output=True)
            manager = call("POST", "/api/auth/keys", {"name": "separate approver", "scopes": ["manage"],
                           "allowed_domains": [domain]}, 201)["api_key"]
            endpoint = base + "/versions/1/destruction"
            schedule = {"action": "schedule", "operation_id": "restore-signing-version", "expected_revision": 0,
                        "destroy_at": (datetime.now(timezone.utc) + timedelta(days=1, minutes=10)).isoformat(),
                        "retention_clearance_id": "signing-fixture-clearance"}
            accepted = call("POST", endpoint, schedule)
            revision = accepted["destruction"]["scheduled_revision"]
            call("POST", base + "/sign-digest", digest, (400, 403))
            approval = {"action": "approve", "operation_id": schedule["operation_id"], "scheduled_revision": revision,
                        "retention_clearance_id": schedule["retention_clearance_id"], "retained_dependencies_cleared": True}
            call("POST", endpoint, approval, 409)
            approved = call("POST", endpoint, approval, credential=manager)
            assert approved["destruction"]["status"] == "approved"
            call("POST", endpoint, dict(approval, action="execute"), 409, manager)
            restored = call("POST", endpoint, {"action": "restore", "operation_id": schedule["operation_id"],
                                               "scheduled_revision": revision})
            assert restored["destruction"]["status"] == "restored"
            call("POST", base + "/sign-digest", digest, (400, 403))
            primary = call("GET", base + "/primary")
            call("POST", base + "/versions/1/state", {"disabled": False, "expected_revision": primary["primary_revision"]})
            signed_again = call("POST", base + "/sign-digest", digest)
            (root / "signature").write_bytes(bytes.fromhex(signed_again["signature_hex"]))
            subprocess.run(["openssl", "dgst", "-" + digest_algorithm, "-verify", str(root / "public.pem"),
                            "-signature", str(root / "signature"), str(root / "invoice")],
                           check=True, capture_output=True)
        enroll = {"action": "enroll", "inventory_id": "invoice-archive", "declared_complete": True}
        call("POST", inventory, enroll, 403, read_only)
        call("POST", inventory, enroll)
        backup_ref = {"action": "retain", "reference_id": "invoice-backup", "kind": "backup",
                      "content_sha256": hashlib.sha256(b"archived invoice fixture").hexdigest(),
                      "key_versions": [1], "expected_revision": 1}
        hold = call("POST", inventory, backup_ref)
        assert hold["inventory"]["references"]["invoice-backup"]["active"]
        call("POST", live + "/revoke", {"reason": "fixture retirement"})
        if digest_algorithm:
            call("POST", base + "/sign-digest", digest, (400, 403))
        call("POST", live + "/destroy", {}, 400)
        release = {"action": "release", "reference_id": "invoice-backup",
                   "evidence_sha256": hashlib.sha256(b"archive disposal receipt").hexdigest(),
                   "expected_revision": 2}
        released = call("POST", inventory, release)
        assert not released["inventory"]["references"]["invoice-backup"]["active"]
        call("POST", live + "/destroy", {})
        if digest_algorithm:
            call("POST", base + "/sign-digest", digest, (400, 403))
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
            if digest_algorithm:
                call("POST", base + "/sign-digest", digest, (400, 403))
        restore_checks.append(case)
    return {"result": "PASS", "key_type": key_type, "openssl_signature_verified": bool(digest_algorithm),
            "http_checks": checks, "receipt": receipt, "restore_checks": restore_checks,
            "api_sha256": hashlib.sha256(Path(api).read_bytes()).hexdigest(),
            "cli_sha256": hashlib.sha256(Path(cli).read_bytes()).hexdigest()}


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    with tempfile.TemporaryDirectory() as tmp:
        result = run(sys.argv[1], sys.argv[2], Path(tmp), sys.argv[4] if len(sys.argv) > 4 else "DataEncrypting")
    Path(sys.argv[3]).write_text(json.dumps(result, indent=2) + "\n")
