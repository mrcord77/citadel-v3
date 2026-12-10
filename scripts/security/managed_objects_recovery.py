"""Live reference app test using disposable SQLite objects and scoped Citadel identities."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile
from urllib.error import HTTPError

from replica_revocation import request, server
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))
from managed_objects import assign, get, http_client, put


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


def run(binary, base):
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
        print("PASS assignment, immutable key choice, authorized exact recovery, wrong tenant and scope")
    with server(binary, store, env) as port, sqlite3.connect(database) as db:
        assert get(db, client(reader), "billing", "december") == message
        manage("POST", f"/api/keys/{dek}/rotate", {})
        assert get(db, client(reader), "billing", "december") == message
        put(db, client(writer), "billing", "february", "post rotation")
        manage("DELETE", "/api/auth/keys/" + reader["key_id"])
        denied(lambda: get(db, client(reader), "billing", "december"), {401})
        assert get(db, client(survivor), "billing", "december") == message
        with db:
            db.execute("UPDATE objects SET blob=(SELECT blob FROM objects WHERE name='january') WHERE name='december'")
        denied(lambda: get(db, client(survivor), "billing", "december"), {400})
        assert get(db, client(survivor), "billing", "january") == "different"
        print("PASS restart, rotation, reader revocation, independent recovery, substituted object rejected")
        manage("POST", f"/api/keys/{dek}/revoke", {"reason": "customer withdrew key"})
    with server(binary, store, env) as port, sqlite3.connect(database) as db:
        for name in ("january", "february"):
            denied(lambda: get(db, client(survivor), "billing", name), {400})
        assert db.execute("SELECT COUNT(*) FROM objects").fetchone()[0] == 3
        print("PASS revoked customer key denies historical and rotated objects after restart; ciphertext retained")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(str(Path(sys.argv[1]).resolve()), Path(tmp))

