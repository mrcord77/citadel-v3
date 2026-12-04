"""Verify stored records and wrapped keys across two compiled ML-KEM providers."""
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
def run(writer, reader, root):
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

    def backup(cli, store, *args):
        subprocess.run([cli, "backup", *args], env=dict(env, CITADEL_DATA_DIR=str(store)), check=True)

    def post(route, payload, status=200, who=token):
        actual, body = request(port, "POST", route, who, payload)
        assert actual == status, (route, actual, status)
        return body

    def key(kind, parent=None, **suites):
        spec = dict(name=kind, key_type=kind)
        if parent:
            spec["parent_id"] = parent
        spec.update(suites)
        kid = post("/api/keys", spec, 201)["key_id"]
        post(f"/api/keys/{kid}/activate", {})
        return kid

    writer_api, writer_cli, writer_name = writer
    reader_api, reader_cli, reader_name = reader
    records = []
    backup(writer_cli, data, "init-revocations")
    with server(writer_api, data, env) as port:
        assert request(port, "GET", "/health", "")[1]["crypto_backend"]["backend"] == writer_name
        domain = key("Domain", key("Root"))
        for suite, tag in [("x25519-mlkem768", 0xA3), ("p384-mlkem1024", 0xA4)]:
            parent = key("KeyEncrypting", domain, wrapping_suite=suite)
            kid = key("DataEncrypting", parent, record_suite=suite)
            for version in range(2):
                if version:
                    post(f"/api/keys/{kid}/rotate", {})
                rid = f"{tag}-{version}"
                text = secrets.token_hex(64)
                blob = post(f"/api/v1/keys/{kid}/records/{rid}/encrypt",
                            dict(plaintext=text, aad="interop", context="archive"))
                assert bytes.fromhex(blob["ciphertext_hex"])[6] == tag
                records.append((rid, text, blob))
            meta = json.loads((data / "keys" / f"{kid}.json").read_text())
            for item in meta["versions"]:
                material = item["secret_key_hex"]
                assert material.startswith("ckw:") and bytes.fromhex(material[4:])[6] == tag

    backup(writer_cli, data, "create", archive)
    backup(reader_cli, restored, "restore", archive)
    with server(reader_api, restored, env) as port:
        assert request(port, "GET", "/health", "")[1]["crypto_backend"]["backend"] == reader_name
        for rid, text, blob in records:
            route = f"/api/v1/records/{rid}/decrypt"
            payload = dict(blob=blob, aad="interop", context="archive")
            damaged = bytearray.fromhex(blob["ciphertext_hex"])
            damaged[-1] ^= 1
            error = post(route, dict(payload, blob=dict(blob, ciphertext_hex=damaged.hex())), 400)
            assert "plaintext" not in error
            assert post(route, payload)["plaintext"] == text
    print(f"PASS {writer_name} -> {reader_name}: both suites, rotation, restore and tamper rejection")


if __name__ == "__main__":
    a, b, c, d = (str(Path(p).resolve()) for p in sys.argv[1:])
    base = (a, b, "rustcrypto")
    candidate = (c, d, "rustcrypto+mlkem-native")
    for writer, reader in [(base, candidate), (candidate, base)]:
        with tempfile.TemporaryDirectory() as temp:
            run(writer, reader, Path(temp))
