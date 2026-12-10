"""Live reference app test using disposable SQLite objects and scoped Citadel identities."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
from urllib.error import HTTPError

from replica_revocation import request, server
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))
from managed_objects import assign, get, http_client, object_context, put
from tink_go_tls import tls_origin


def denied(action, allowed):
    try:
        action()
    except HTTPError as error:
        with error:
            assert error.code in allowed, error.code
            body = json.load(error)
            assert isinstance(body, dict) and "plaintext" not in body
    else:
        raise AssertionError("service allowed a forbidden operation")


def run(binary, base, node=None):
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    database = base / "objects.db"
    store = base / "kms"
    store.mkdir()
    message = "Invoice \u20ac94\r\npaid " + secrets.token_hex(16)
    def manage(method, path, payload=None, expected=200):
        status, obj = request(port, method, path, admin, payload)
        assert status == expected, (method, path, status)
        return obj
    def key(kind, parent=None):
        spec = dict(name=kind + secrets.token_hex(3), key_type=kind)
        if parent:
            spec["parent_id"] = parent
        ident = manage("POST", "/api/keys", spec, 201)["key_id"]
        manage("POST", f"/api/keys/{ident}/activate", {})
        return ident
    def user(scope, domain):
        return manage("POST", "/api/auth/keys", dict(name=scope + secrets.token_hex(3),
                      scopes=[scope], allowed_domains=[domain]), 201)
    def node_call(origin, cert, principal, method, key_id, args, expected_error=None):
        child_env = dict(os.environ, CITADEL_API_URL=origin, CITADEL_API_KEY=principal["api_key"])
        child_env.pop("NODE_TLS_REJECT_UNAUTHORIZED", None)
        child_env.pop("NODE_EXTRA_CA_CERTS", None)
        if cert:
            child_env["NODE_EXTRA_CA_CERTS"] = str(cert)
        result = subprocess.run([node, str(Path(__file__).with_name("node_record.mjs"))],
                                input=json.dumps(dict(method=method, key=key_id, args=args)),
                                text=True, env=child_env, capture_output=True, timeout=40)
        if expected_error:
            assert result.returncode == 1 and not result.stdout and expected_error in result.stderr, result.stderr
            return None
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def client(identity):
        return http_client(f"http://127.0.0.1:{port}", identity["api_key"], loopback_test=True)
    with server(binary, store, env) as port, sqlite3.connect(database) as db:
        root = key("Root")
        domain = key("Domain", root)
        foreign = key("Domain", root)
        dek = key("DataEncrypting", key("KeyEncrypting", domain))
        writer, reader, outsider = user("record-write", domain), user("record-read", domain), user("record-read", foreign)
        survivor = user("record-read", domain)
        assign(db, "billing", dek)
        assign(db, "billing", dek)
        try:
            assign(db, "billing", root)
        except ValueError:
            pass
        else:
            raise AssertionError("assignment replaced")
        put(db, client(writer), "billing", "december", message)
        put(db, client(writer), "billing", "january", "different")
        assert get(db, client(reader), "billing", "december") == message
        denied(lambda: get(db, client(outsider), "billing", "december"), {400})
        denied(lambda: put(db, client(reader), "billing", "forbidden", "unused"), {403})
        assert not db.execute("SELECT 1 FROM objects WHERE name='forbidden'").fetchone()
        assert message.encode() not in database.read_bytes()
        if node:
            record_id, fields = object_context("billing", "december", dek)
            args = [fields["aad"], fields["context"]]
            blob = json.loads(db.execute("SELECT blob FROM objects WHERE name='december'").fetchone()[0])
            node_message = "Node invoice\u0000\u20ac " + secrets.token_hex(16)
            with tls_origin(port) as (origin, cert):
                assert node_call(origin, cert, reader, "decrypt", dek, [record_id, blob, *args]) == message
                node_call(origin, None, reader, "decrypt", dek, [record_id, blob, *args], "fetch failed")
                node_call(origin, cert, writer, "decrypt", dek, [record_id, blob, *args], "HTTP 403")
                node_call(origin, cert, outsider, "decrypt", dek, [record_id, blob, *args], "HTTP 400")
                node_call(origin, cert, reader, "decrypt", dek, ["other", blob, *args], "HTTP 400")
                node_call(origin, cert, reader, "decrypt", dek, [record_id, blob, "wrong", args[1]], "HTTP 400")
                node_call(origin, cert, reader, "decrypt", root, [record_id, blob, *args], "assigned key")
                node_blob = node_call(origin, cert, writer, "encrypt", dek, [record_id, node_message, *args])
            opened = client(reader)(f"/api/v1/records/{record_id}/decrypt", dict(fields, blob=node_blob))
            assert opened["plaintext"] == node_message
            print("PASS Python and Node records in both directions over verified TLS, scope and record binding")
        print("PASS assignment, immutable key choice, authorized exact recovery, wrong tenant and scope")
    with server(binary, store, env) as port, sqlite3.connect(database) as db:
        assert get(db, client(reader), "billing", "december") == message
        manage("POST", f"/api/keys/{dek}/rotate", {})
        assert get(db, client(reader), "billing", "december") == message
        put(db, client(writer), "billing", "february", "post rotation")
        manage("DELETE", "/api/auth/keys/" + reader["key_id"])
        denied(lambda: get(db, client(reader), "billing", "december"), {401})
        assert get(db, client(survivor), "billing", "december") == message
        if node:
            with tls_origin(port) as (origin, cert):
                assert node_call(origin, cert, survivor, "decrypt", dek, [record_id, node_blob, *args]) == node_message
                node_call(origin, cert, reader, "decrypt", dek, [record_id, node_blob, *args], "HTTP 401")
        with db:
            db.execute("UPDATE objects SET blob=(SELECT blob FROM objects WHERE name='january') WHERE name='december'")
        denied(lambda: get(db, client(survivor), "billing", "december"), {400})
        assert get(db, client(survivor), "billing", "january") == "different"
        print("PASS restart, rotation, reader revocation, independent recovery, substituted object rejected")
        manage("POST", f"/api/keys/{dek}/revoke", {"reason": "customer withdrew key"})
    with server(binary, store, env) as port, sqlite3.connect(database) as db:
        if node:
            with tls_origin(port) as (origin, cert):
                node_call(origin, cert, survivor, "decrypt", dek, [record_id, node_blob, *args], "HTTP 400")
        for name in ("january", "february"):
            denied(lambda: get(db, client(survivor), "billing", name), {400})
        assert db.execute("SELECT COUNT(*) FROM objects").fetchone()[0] == 3
        print("PASS revoked customer key denies historical and rotated objects after restart; ciphertext retained")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(str(Path(sys.argv[1]).resolve()), Path(tmp), sys.argv[2] if len(sys.argv) > 2 else None)

