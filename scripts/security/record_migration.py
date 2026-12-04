"""Exercise a managed A3 to A4 migration, conflicting edits, rotation, revocation and restore."""
import hashlib
import hmac
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile

from replica_revocation import request, server
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "examples"))
from migrate_records_sqlite import migrate


def run(api, cli, root):
    master, token = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    data, restored, archive = [root / n for n in ("source", "restored", "keys.backup")]
    env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_RATE_LIMIT_BURST="1000",
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest())
    for name in ("REVOCATION", "CHECKPOINT"):
        directory = root / name
        directory.mkdir()
        env["CITADEL_" + name + "_DIR"] = str(directory)

    def backup(store, *args):
        subprocess.run([cli, "backup", *args], env=dict(env, CITADEL_DATA_DIR=str(store)), check=True)

    def post(route, payload, status=200, who=token):
        actual, body = request(port, "POST", route, who, payload)
        assert actual == status, (route, actual, status)
        return body

    def key(kind, parent=None, suite=None):
        spec = dict(name=kind, key_type=kind)
        if parent:
            spec["parent_id"] = parent
        if suite:
            spec["record_suite"] = suite
        kid = post("/api/keys", spec, 201)["key_id"]
        post(f"/api/keys/{kid}/activate", {})
        return kid

    backup(data, "init-revocations")
    associated = dict(aad="a", context="c")
    with sqlite3.connect(root / "records.db") as db, server(api, data, env) as port:
        db.execute("CREATE TABLE records(id TEXT PRIMARY KEY,revision INTEGER,blob TEXT,aad TEXT,context TEXT)")
        root_id = key("Root")
        domain = key("Domain", root_id)
        kek = key("KeyEncrypting", domain)
        source = key("DataEncrypting", kek)
        dest = key("DataEncrypting", kek, "p384-mlkem1024")
        outsider = key("DataEncrypting", key("KeyEncrypting", key("Domain", root_id)))
        def encrypt(text):
            return post(f"/api/v1/keys/{source}/records/test/encrypt", dict(associated, plaintext=text))
        original = encrypt("first revision")
        updated = encrypt("concurrent edit")
        db.execute("INSERT INTO records VALUES(?,0,?,?,?)", ("test", json.dumps(original), "a", "c"))
        db.commit()
        route = "/api/v1/records/test/migrate"
        payload = dict(associated, blob=original, destination_key_id=dest)
        post(route, dict(payload, destination_key_id=outsider), 403)
        post(route.replace("/test/", "/other/"), payload, 400)
        for scope in ("record-read", "record-write"):
            identity = post("/api/auth/keys", dict(name=scope, scopes=[scope], allowed_domains=[domain]), 201)
            post(route, payload, 403, identity["api_key"])
        both = post("/api/auth/keys", dict(name="migration", scopes=["record-read", "record-write"],
                                           allowed_domains=[domain]), 201)["api_key"]
        def conflict(record, payload):
            replacement = post(route, payload)
            with sqlite3.connect(root / "records.db") as writer:
                writer.execute("UPDATE records SET revision=revision+1,blob=? WHERE id=?", (json.dumps(updated), record))
            return replacement
        assert migrate(db, dest, conflict) == (0, 1)
        assert migrate(db, dest, lambda _, p: post(route, p, who=both)) == (1, 0)
        assert migrate(db, dest, lambda *_: None) == (0, 0)
        converted = json.loads(db.execute("SELECT blob FROM records").fetchone()[0])
        assert bytes.fromhex(converted["ciphertext_hex"])[6] == 0xA4
        post(f"/api/keys/{dest}/rotate", {})
        latest = post(f"/api/v1/keys/{dest}/records/test/encrypt", dict(associated, plaintext="after rotation"))
        assert bytes.fromhex(latest["ciphertext_hex"])[6] == 0xA4
        round_trip = post(route, dict(associated, blob=converted, destination_key_id=source), who=both)
        assert bytes.fromhex(round_trip["ciphertext_hex"])[6] == 0xA3
        assert post("/api/v1/records/test/decrypt", dict(associated, blob=round_trip))["plaintext"] == "concurrent edit"
        signing = key("Signing", kek)
        signatures = []
        for version in (1, 2):
            signed = post(f"/api/keys/{signing}/sign", {"payload_hex": "010203"})
            assert signed["key_version"] == version
            signatures.append(dict(key_id=signing, key_version=version, payload_hex="010203",
                                   signature_hex=signed["signature_hex"]))
            if version == 1:
                post(f"/api/keys/{signing}/rotate", {})
        for name in ("a", "b"):
            blob = post(f"/api/v1/keys/{source}/records/{name}/encrypt", dict(associated, plaintext=name))
            db.execute("INSERT INTO records VALUES(?,0,?,?,?)", (name, json.dumps(blob), "a", "c"))
        db.commit()

        # The first row commits. The process loses the API result for the second row before committing it.
        def interrupted_worker():
            with sqlite3.connect(root / "records.db") as worker_db:
                def convert(record_id, body):
                    result = post(f"/api/v1/records/{record_id}/migrate", body, who=both)
                    if record_id == "b":
                        os._exit(73)
                    return result
                migrate(worker_db, dest, convert)

        worker = multiprocessing.get_context("fork").Process(target=interrupted_worker)
        worker.start()
        worker.join(20)
        if worker.is_alive():
            worker.kill()
            worker.join()
        assert worker.exitcode == 73
        def revisions():
            return list(db.execute("SELECT id,revision FROM records WHERE id IN ('a','b') ORDER BY id"))
        assert revisions() == [("a", 1), ("b", 0)]
        assert migrate(db, dest, lambda r, body: post(f"/api/v1/records/{r}/migrate", body, who=both)) == (1, 0)
        assert revisions() == [("a", 1), ("b", 1)]
        for name, raw in db.execute("SELECT id,blob FROM records WHERE id IN ('a','b')"):
            response = post(f"/api/v1/records/{name}/decrypt", dict(associated, blob=json.loads(raw)))
            assert response["plaintext"] == name
        post(f"/api/keys/{source}/revoke", {"reason": "migration complete"})
        code, body = request(port, "POST", route, both, payload)
        assert code in (400, 403) and isinstance(body, dict) and "error" in body
        assert "ciphertext_hex" not in body and "plaintext" not in body
    backup(data, "create", archive)
    backup(restored, "restore", archive)
    with server(api, restored, env) as port:
        read = "/api/v1/records/test/decrypt"
        post(read, dict(associated, blob=original), 400)
        for signature in signatures:
            assert post("/api/verify", signature)["valid"] is True
            assert post("/api/verify", dict(signature, payload_hex="010204"))["valid"] is False
        for blob, text in [(converted, "concurrent edit"), (latest, "after rotation")]:
            assert post(read, dict(associated, blob=blob))["plaintext"] == text
    print("PASS concurrent edit survived migration, destination rotation, source revocation and restore")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(*[str(Path(p).resolve()) for p in sys.argv[1:]], Path(tmp))
