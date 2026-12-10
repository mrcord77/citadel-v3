"""Exercise an invoice reader across deliberate conditional-credential replacement."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from clean_restore_guest import create, environment, prepare
from replica_revocation import request, server


def exercise(api, cli, helper, coordinator, work):
    source = work / "state"
    prepare(api, cli, source)
    fixture = json.loads((source / "fixture.json").read_bytes())
    admin = fixture["survivor"]
    data = source / "data"
    root = source / "root.key"
    credentials = source / "api-keys.json"
    env = environment(root, credentials, source / "journal", source / "checkpoint")
    next_key = source / "next.key"
    next_key.write_bytes(secrets.token_bytes(32))
    next_key.chmod(0o600)

    def rekey(command, success=True):
        args = [sys.executable, coordinator, command, source / "rekey.json"]
        if command == "prepare":
            args += ["--helper", helper, "--tokens", source / "tokens.json"]
        proc = subprocess.run(args, env=env, capture_output=True, timeout=60)
        assert (proc.returncode == 0) == success, (command, proc.returncode, proc.stderr[-300:])
        return proc.stderr

    plain = "Conditional invoice 348, USD 72.05"
    context = dict(context="billing", aad="tenant")
    decrypt = "/api/v1/records/invoice/decrypt"
    window = {"expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")}
    with server(api, data, env) as port:
        top = create(port, admin, "conditional-root", "Root")
        domain = create(port, admin, "billing", "Domain", top)
        kek = create(port, admin, "invoice-wrap", "KeyEncrypting", domain)
        key = create(port, admin, "invoices", "DataEncrypting", kek)
        policy = dict(name="invoice-reader", allowed_domains=[domain], scopes=["record-read"], validity=window)
        status, reader = request(port, "POST", "/api/auth/keys", admin, policy)
        assert status == 201, status
        status, blob = request(port, "POST", f"/api/v1/keys/{key}/records/invoice/encrypt", admin,
                               dict(context, plaintext=plain))
        assert status == 200, status
        status, entries = request(port, "GET", "/api/auth/keys", admin)
        assert status == 200
        original_policy = next(row for row in entries if row["id"] == reader["key_id"])
        read = dict(context, blob=blob)
        status, body = request(port, "POST", decrypt, reader["api_key"], read)
        assert status == 200 and body["plaintext"] == plain
    inventory = source / "tokens.json"
    original_tokens = inventory.read_bytes()
    inventory.write_text(json.dumps(dict(json.loads(original_tokens), **{reader["key_id"]:reader["api_key"]})))
    old_root_digest = hashlib.sha256(root.read_bytes()).digest()
    error = rekey("prepare", success=False)
    assert b"revoke conditional credential" in error and reader["key_id"].encode() in error
    rekey("cancel")
    assert hashlib.sha256(root.read_bytes()).digest() == old_root_digest
    with server(api, data, env) as port:
        status, body = request(port, "POST", decrypt, reader["api_key"], read)
        assert status == 200 and body["plaintext"] == plain
        assert request(port, "DELETE", "/api/auth/keys/"+reader["key_id"], admin)[0] == 200
        assert request(port, "POST", decrypt, reader["api_key"], read)[0] == 401
    inventory.write_bytes(original_tokens)
    rekey("prepare")
    rekey("commit")
    rekey("verify")
    assert root.read_bytes() == next_key.read_bytes() and hashlib.sha256(root.read_bytes()).digest() != old_root_digest
    with server(api, data, env) as port:
        assert request(port, "POST", decrypt, reader["api_key"], read)[0] == 401
        status, replacement = request(port, "POST", "/api/auth/keys", admin, policy)
        assert status == 201 and reader["key_id"] != replacement["key_id"]
        status, entries = request(port, "GET", "/api/auth/keys", admin)
        assert status == 200
        actual = next(row for row in entries if row["id"] == replacement["key_id"])
        assert all(actual[k] == original_policy[k] for k in ("scopes", "allowed_domains", "validity"))
        assert actual["scopes"] == ["record-read"] and actual["allowed_domains"] == [domain]
        assert datetime.fromisoformat(actual["validity"]["expires_at"]) == datetime.fromisoformat(window["expires_at"])
        status, body = request(port, "POST", decrypt, replacement["api_key"], read)
        assert status == 200 and body["plaintext"] == plain
        assert request(port, "POST", f"/api/v1/keys/{key}/records/invoice/encrypt", replacement["api_key"],
                       dict(context, plaintext=plain))[0] == 403
    with server(api, data, env) as port:
        assert request(port, "POST", decrypt, reader["api_key"], read)[0] == 401
        status, body = request(port, "POST", decrypt, replacement["api_key"], read)
        assert status == 200 and body["plaintext"] == plain
    return dict(result="PASS", original_reader_before=True, unsafe_prepare_refused=True,
                original_reader_after_cancel=True, retired_reader_denied_after_restart=True,
                replacement_read_exact=True, replacement_write_denied=True, same_verified_validity=window,
                api_sha256=hashlib.sha256(api.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "cli", "helper", "receipt"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--coordinator", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    with tempfile.TemporaryDirectory() as root:
        coordinator = args.coordinator or Path(__file__).resolve().parents[1] / "offline_master_rekey.py"
        result = exercise(args.api.resolve(), args.cli.resolve(), args.helper.resolve(), coordinator.resolve(), Path(root))
    args.receipt.write_text(json.dumps(result, indent=2))