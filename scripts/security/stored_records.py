"""Use the public API and backup CLI to exercise a stored record across its lifetime."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from compare_api_decrypt import compose_redis
from replica_revocation import request, server


def exercise(api, cli, root):
    (root / "journal").mkdir()
    (root / "checkpoint").mkdir()
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_MASTER_KEY=master.hex(), CITADEL_ENV="production",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_REVOCATION_DIR=str(root / "journal"), CITADEL_CHECKPOINT_DIR=str(root / "checkpoint"),
               CITADEL_RATE_LIMIT_BURST="1000")
    archive = root / "backup.ctdlbak"
    restored = root / "restored"

    def backup(directory, *args):
        subprocess.run([cli, "backup", *args], env=dict(env, CITADEL_DATA_DIR=str(directory)), check=True)

    def call(port, method, path, token, payload=None, *, expect=200):
        code, body = request(port, method, path, token, payload)
        if code != expect or (expect >= 400 and isinstance(body, dict) and "plaintext" in body):
            raise RuntimeError(f"{method} {path}: expected {expect}, received {code}")
        return body

    def create(port, kind, parent=None):
        spec = {"name": kind + secrets.token_hex(4), "key_type": kind}
        if parent:
            spec["parent_id"] = parent
        kid = call(port, "POST", "/api/keys", admin, spec, expect=201)["key_id"]
        call(port, "POST", f"/api/keys/{kid}/activate", admin, {})
        return kid

    def identity(port, scope, domain):
        return call(port, "POST", "/api/auth/keys", admin, {
            "name": scope, "scopes": [scope], "allowed_domains": [domain]}, expect=201)

    associated = {"aad": "account", "context": "archive"}
    record = "/api/v1/records/invoice-1/decrypt"
    plaintext = "invoice\nλ " + secrets.token_hex(24)
    with compose_redis(env, root) as (url, _, _, recreate):
        env.update(CITADEL_REPLAY_STORE="redis", CITADEL_REDIS_URL=url)
        with tempfile.TemporaryDirectory(dir=root) as original:
            source = Path(original)
            backup(source, "init-revocations")
            with server(api, source, env):
                pass  # Bootstrap the credential table before selecting shared-file mode.
            (source / "api-keys.json").replace(root / "credentials.json")
            env["CITADEL_API_KEYS_PATH"] = str(root / "credentials.json")
            with server(api, source, env) as port:
                top = create(port, "Root")
                tenant = create(port, "Domain", top)
                other = create(port, "Domain", top)
                key = create(port, "DataEncrypting", create(port, "KeyEncrypting", tenant))
                writer = identity(port, "record-write", tenant)["api_key"]
                reader = identity(port, "record-read", tenant)
                survivor = identity(port, "record-read", tenant)["api_key"]
                outsider = identity(port, "record-read", other)["api_key"]
                write = f"/api/v1/keys/{key}/records/invoice-1/encrypt"
                data = dict(associated, plaintext=plaintext)
                blob = call(port, "POST", write, writer, data)
                wire = bytes.fromhex(blob["ciphertext_hex"])
                # CTD2, X25519+ML-KEM-768, HKDF-SHA256, AES-256-GCM.
                assert wire[:10] == b"CTD2" + bytes.fromhex("0200a3c1b100")
                read = dict(associated, blob=blob)
                wrong_suite = wire[:6] + b"\x00" + wire[7:]
                call(port, "POST", record, survivor,
                     dict(read, blob=dict(blob, ciphertext_hex=wrong_suite.hex())), expect=400)
                call(port, "POST", record, reader["api_key"], read)  # discard first response
                assert call(port, "POST", record, reader["api_key"], read)["plaintext"] == plaintext
                call(port, "POST", record, writer, read, expect=403)
                call(port, "POST", write, reader["api_key"], data, expect=403)
                call(port, "POST", record, outsider, read, expect=400)
                call(port, "POST", record.replace("invoice-1", "invoice-2"), survivor, read, expect=400)
                call(port, "POST", record, survivor, dict(read, aad="different"), expect=400)
                call(port, "POST", "/api/decrypt", admin, read, expect=400)
                legacy = call(port, "POST", f"/api/keys/{key}/encrypt", admin, data)
                legacy_read = dict(associated, blob=legacy)
                call(port, "POST", record, survivor, legacy_read, expect=400)
                assert call(port, "POST", "/api/decrypt", admin, legacy_read)["plaintext"] == plaintext
                call(port, "POST", record, survivor, legacy_read, expect=400)
                call(port, "POST", "/api/decrypt", admin, legacy_read, expect=400)
                call(port, "POST", f"/api/keys/{key}/rotate", admin, {})
                second = call(port, "POST", write, writer, dict(data, plaintext=plaintext + " amended"))
                assert second["key_id"] == key and second["key_version"] == blob["key_version"] + 1
                rotate = f"/api/keys/{key}/rotate"
                with ThreadPoolExecutor(max_workers=4) as workers:
                    rotations = [workers.submit(call, port, "POST", rotate, admin, {}) for _ in range(4)]
                    for rotation in rotations:
                        rotation.result()
                latest = call(port, "POST", write, writer, dict(data, plaintext="after rotations"))
                assert latest["key_version"] == second["key_version"] + len(rotations), (
                    "successful concurrent rotations lost a key version", latest["key_version"])
            backup(source, "create", archive)
            with server(api, source, env) as port:
                call(port, "DELETE", "/api/auth/keys/" + reader["key_id"], admin)
                call(port, "POST", record, reader["api_key"], read, expect=401)
        env["CITADEL_REDIS_URL"] = recreate()
        backup(restored, "restore", archive)
        with server(api, restored, env) as port:
            call(port, "POST", record, reader["api_key"], read, expect=401)
            for encrypted, expected in [(blob, plaintext), (second, plaintext + " amended"),
                                        (latest, "after rotations")]:
                response = call(port, "POST", record, survivor, dict(associated, blob=encrypted))
                assert response["plaintext"].encode() == expected.encode()
            call(port, "POST", "/api/decrypt", admin, legacy_read, expect=400)
            call(port, "POST", f"/api/keys/{key}/revoke", admin, {"reason": "retired"})
            call(port, "POST", record, survivor, read, expect=400)
    print("PASS retry, record identity, tenant and scope isolation, legacy replay, rotation, restore and revocation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("api", type=Path)
    parser.add_argument("cli", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        exercise(args.api.resolve(), args.cli.resolve(), Path(temp))
