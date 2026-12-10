"""Exercise SQLite invoices, managed AES, native migration and encrypted restore."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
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
import threading

from replica_revocation import request, server


def exercise(api, cli, root):
    checks, commands, samples = [], [], {}
    lock = threading.Lock()
    encryptions = 0
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    live, restored, journal, checkpoint, authority = (root / name for name in ("live", "restored", "journal", "checkpoint", "authority"))
    for directory in (live, journal, checkpoint, authority):
        directory.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_ENABLE_VERSION_DESTRUCTION="1", CITADEL_REVOCATION_DIR=str(journal),
               CITADEL_CHECKPOINT_DIR=str(checkpoint),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        with lock:
            checks.append(label)

    def call(method, path, token=admin, data=None, status=200):
        code, body = request(port, method, path, token, data)
        if code != status:
            raise RuntimeError(f"{method} {path}: {code}, expected {status}: {body}")
        check(f"{method} {path}: {status}", True)
        return body

    def offline(directory, *arguments):
        process = subprocess.run([cli, *arguments], env=dict(env, CITADEL_DATA_DIR=str(directory)),
                                 capture_output=True, text=True, timeout=60)
        commands.append({"arguments": list(arguments), "exit_code": process.returncode,
                         "stdout": process.stdout, "stderr": process.stderr})
        if process.returncode:
            raise RuntimeError(f"Offline {' '.join(arguments)} failed: {process.stderr}")

    offline(live, "backup", "init-revocations")
    with server(api, live, env):
        pass
    (live / "api-keys.json").rename(authority / "credentials.json")
    env["CITADEL_API_KEYS_PATH"] = str(authority / "credentials.json")

    def key(kind, parent=None):
        data = {"name": "managed-invoices", "key_type": kind}
        if parent:
            data["parent_id"] = parent
        kid = call("POST", "/api/keys", data=data, status=201)["key_id"]
        call("POST", f"/api/keys/{kid}/activate", data={})
        return kid

    def identity(scope, domain):
        return call("POST", "/api/auth/keys", data={"name": "managed-role", "scopes": [scope],
                    "allowed_domains": [domain]}, status=201)

    def encrypt(plaintext, aad=b"", token=None):
        nonlocal encryptions
        blob = call("POST", base + "/symmetric-encrypt", writer if token is None else token,
                    {"plaintext_hex": plaintext.hex(), "aad_hex": aad.hex()})
        check("Exact managed ciphertext fields", set(blob) == {"format", "key_id", "key_version", "nonce_hex", "ciphertext_hex"})
        check("Managed format, key and nonce contract", blob["format"] == "citadel-managed-aes256gcm-v1"
              and blob["key_id"] == kid and len(bytes.fromhex(blob["nonce_hex"])) == 12
              and len(bytes.fromhex(blob["ciphertext_hex"])) == len(plaintext) + 16)
        with lock:
            encryptions += 1
        return blob

    def decrypt(blob, aad, expected, token=None):
        body = call("POST", base + "/symmetric-decrypt", reader if token is None else token,
                    {"blob": blob, "aad_hex": aad.hex()})
        check("Recovered exact application bytes", body == {"plaintext_hex": expected.hex()})
        return body

    def denied(blob, aad=b"", token=None):
        body = call("POST", base + "/symmetric-decrypt", reader if token is None else token,
                    {"blob": blob, "aad_hex": aad.hex()}, 400)
        check("Uniform decrypt denial without plaintext", body == {"error": "operation failed"})
        return body

    db = sqlite3.connect(root / "invoices.sqlite")
    db.execute("CREATE TABLE invoices (id TEXT PRIMARY KEY, aad BLOB NOT NULL, ciphertext TEXT NOT NULL)")
    expected = {}

    def store_invoice(record, text):
        aad = ("billing/" + record).encode()
        blob = encrypt(text, aad)
        db.execute("INSERT INTO invoices VALUES (?, ?, ?)", (record, aad, json.dumps(blob)))
        db.commit()
        expected[record] = text
        return blob, aad

    def recover_invoices(token):
        for record, aad, ciphertext in db.execute("SELECT id, aad, ciphertext FROM invoices ORDER BY id"):
            decrypt(json.loads(ciphertext), aad, expected[record], token)

    with server(api, live, env) as port:
        domain = key("Domain", key("Root"))
        other_domain = key("Domain", key("Root"))
        source, destination = key("KeyEncrypting", domain), key("KeyEncrypting", domain)
        kid = key("Symmetric", source)
        legacy = key("DataEncrypting", source)
        mac = key("Mac", source)
        base = f"/api/v2/kms/keys/{kid}"
        writer = identity("data-encrypt", domain)["api_key"]
        original_reader = identity("data-decrypt", domain)
        reader = original_reader["api_key"]
        survivor = identity("data-decrypt", domain)["api_key"]
        other = identity("data-decrypt", other_domain)["api_key"]
        invoice_one = json.dumps({"invoice": "0001", "patient": "synthetic-0001", "amount": "731.19"}).encode()
        one, aad = store_invoice("0001", invoice_one)
        samples["blob"] = one
        samples["decrypted"] = decrypt(one, aad, invoice_one)
        decrypt(one, aad, invoice_one)
        another = encrypt(invoice_one, aad)
        check("Repeated encryption chooses a fresh nonce and ciphertext", another["nonce_hex"] != one["nonce_hex"]
              and another["ciphertext_hex"] != one["ciphertext_hex"])
        for role in ("read", "manage", "sign", "mac-sign", "data-decrypt"):
            call("POST", base + "/symmetric-encrypt", identity(role, domain)["api_key"],
                 {"plaintext_hex": "00", "aad_hex": ""}, 403)
        call("POST", base + "/symmetric-decrypt", writer, {"blob": one, "aad_hex": aad.hex()}, 403)
        denied(one, aad, other)
        for wrong in (legacy, mac):
            call("POST", f"/api/v2/kms/keys/{wrong}/symmetric-encrypt", writer,
                 {"plaintext_hex": "00", "aad_hex": ""}, 400)
        call("POST", f"/api/keys/{kid}/encrypt", data={"plaintext": "invoice", "aad": "", "context": ""}, status=400)
        call("POST", base + "/mac-sign", data={"payload_hex": "00"}, status=404)
        call("GET", base + "/versions/1/public-key", status=404)
        legacy_blob = call("POST", f"/api/v1/keys/{legacy}/records/legacy/encrypt",
                           data={"plaintext": "legacy invoice", "aad": "billing", "context": "prod"})
        check("Existing hybrid record remains readable", call("POST", "/api/v1/records/legacy/decrypt",
              data={"blob": legacy_blob, "aad": "billing", "context": "prod"})["plaintext"] == "legacy invoice")
        mutations = [dict(one, nonce_hex="00" * 12), dict(one, key_version=99),
                     dict(one, key_id=legacy), dict(one, format="unknown"), dict(one, ciphertext_hex="00"),
                     dict(one, ciphertext_hex=one["ciphertext_hex"][:-2] + ("00" if one["ciphertext_hex"][-2:] != "00" else "01")),
                     dict(one, unexpected="field")]
        for changed in mutations:
            denied(changed, aad)
        denied(one, b"billing/0002")
        call("POST", base + "/symmetric-encrypt", writer, {"plaintext_hex": "00", "aad_hex": "", "nonce_hex": "00" * 12}, 400)
        empty = encrypt(b"")
        decrypt(empty, b"", b"")
        largest = bytes(range(256)) * 2048
        decrypt(encrypt(largest), b"", largest)
        longest_aad = bytes(range(256)) * 256
        decrypt(encrypt(b"binary AAD", longest_aad), longest_aad, b"binary AAD")
        call("POST", base + "/symmetric-encrypt", writer, {"plaintext_hex": (largest + b"\x00").hex(), "aad_hex": ""}, 413)
        call("POST", base + "/symmetric-encrypt", writer, {"plaintext_hex": "", "aad_hex": (longest_aad + b"\x00").hex()}, 413)
        with ThreadPoolExecutor(max_workers=8) as pool:
            concurrent = list(pool.map(lambda _: encrypt(b"concurrent invoice"), range(16)))
        check("Concurrent encryption returns distinct nonces", len({b["nonce_hex"] for b in concurrent}) == 16)
        call("POST", f"/api/keys/{source}/rotate", data={})
        call("POST", base + "/rotate", data={"expected_revision": 0})
        two, _ = store_invoice("0002", b"synthetic invoice 0002 after rotation")
        check("New invoice names new AES version", two["key_version"] == 2)
        recover_invoices(reader)
        call("POST", base + "/versions/1/state", data={"disabled": True, "expected_revision": 1})
        denied(one, aad)
        call("POST", base + "/versions/1/state", data={"disabled": False, "expected_revision": 2})
        decrypt(one, aad, invoice_one)
        call("POST", base + "/versions/1/destruction", data={"action": "schedule", "operation_id": "aes-unsupported",
             "expected_revision": 3, "destroy_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
             "retention_clearance_id": "aes-retention"}, status=409)
        inventory = call("GET", base + "/versions/2")["inventory"]
        check("Purpose and algorithm inventory", inventory == {"purpose": "managed-symmetric-encryption", "algorithm": "aes256-gcm"})
        parent = live / "keys" / f"{source}.json"
        missing = root / "missing-parent"
        parent.rename(missing)
        try:
            denied(one, aad, admin)
            call("POST", base + "/symmetric-encrypt", admin, {"plaintext_hex": "00", "aad_hex": ""}, 503)
        finally:
            missing.rename(parent)
        recover_invoices(reader)
        metadata = json.loads((live / "keys" / f"{kid}.json").read_text())
        check("Durable usage equals successful encryptions", metadata["usage_count"] == encryptions)
        check("All AES versions are KEK-wrapped without public key bytes", all(v["secret_key_hex"].startswith("ckw:")
              and not v["public_key_hex"] for v in metadata["versions"]))

    archive = root / "invoices.ctdlbak"
    offline(live, "key", "generate", "--name", "cli-managed-aes", "--key-type", "symmetric",
            "--parent", destination, "--policy", "default-managed-aes", "--activate")
    cli_keys = [json.loads(path.read_text()) for path in (live / "keys").glob("*.json")]
    cli_key = next(row["id"] for row in cli_keys if row["name"] == "cli-managed-aes")
    offline(live, "backup", "create", str(archive))
    offline(live, "backup", "verify", str(archive))
    archive_hash = hashlib.sha256(archive.read_bytes()).hexdigest()
    offline(live, "key", "migrate-parent", "--from", source, "--to", destination)
    offline(restored, "backup", "restore", str(archive))
    with server(api, live, env) as port:
        recover_invoices(reader)
        cli_blob = call("POST", f"/api/v2/kms/keys/{cli_key}/symmetric-encrypt", writer,
                        {"plaintext_hex": b"CLI provisioned invoice".hex(), "aad_hex": ""})
        check("CLI-provisioned AES key performs the intended API operation", call("POST",
              f"/api/v2/kms/keys/{cli_key}/symmetric-decrypt", reader,
              {"blob": cli_blob, "aad_hex": ""}) == {"plaintext_hex": b"CLI provisioned invoice".hex()})
        check("Both AES versions migrated to the new KEK", all(v["wrapping_key_id"] == destination
              for v in json.loads((live / "keys" / f"{kid}.json").read_text())["versions"]))
        call("DELETE", "/api/auth/keys/" + original_reader["key_id"])
        call("POST", base + "/symmetric-decrypt", reader, {"blob": one, "aad_hex": aad.hex()}, 401)
        recover_invoices(survivor)
    with server(api, restored, env) as port:
        call("POST", base + "/symmetric-decrypt", reader, {"blob": one, "aad_hex": aad.hex()}, 401)
        recover_invoices(survivor)
        call("POST", f"/api/keys/{kid}/revoke", data={"reason": "managed AES rehearsal"})
        denied(one, aad, survivor)
    stale = subprocess.run([api], env=dict(env, CITADEL_DATA_DIR=str(live), CITADEL_PORT="0"),
                           capture_output=True, text=True, timeout=20)
    check("Stale active metadata cannot reopen a retained-revoked key", stale.returncode != 0
          and "local key state conflicts with revocation history" in stale.stderr)

    # Keep a small retained lifetime budget while restoring older key metadata.
    budget_live, budget_restored = root / "budget-live", root / "budget-restored"
    budget_env = dict(env, CITADEL_MANAGED_AES_DEFAULT_MAX_ENCRYPTIONS="3")
    budget_records = []
    budget_aad = b"limited-budget".hex()
    with server(api, budget_live, budget_env) as port:
        budget_domain = key("Domain", key("Root"))
        budget_key = key("Symmetric", key("KeyEncrypting", budget_domain))
        budget_base = f"/api/v2/kms/keys/{budget_key}"
        for plaintext in (b"budget invoice 1", b"budget invoice 2"):
            blob = call("POST", budget_base + "/symmetric-encrypt",
                        data={"plaintext_hex": plaintext.hex(), "aad_hex": budget_aad})
            budget_records.append((blob, plaintext))
    budget_archive = root / "budget.ctdlbak"
    offline(budget_live, "backup", "create", str(budget_archive))
    with server(api, budget_live, budget_env) as port:
        third = b"budget invoice 3 after backup"
        blob = call("POST", budget_base + "/symmetric-encrypt",
                    data={"plaintext_hex": third.hex(), "aad_hex": budget_aad})
        budget_records.append((blob, third))
        call("POST", budget_base + "/symmetric-encrypt", data={"plaintext_hex": "00", "aad_hex": ""}, status=400)
        unavailable = root / "quota-checkpoint-offline"
        checkpoint.rename(unavailable)
        try:
            call("POST", budget_base + "/symmetric-encrypt", data={"plaintext_hex": "00", "aad_hex": ""}, status=503)
            outage = call("POST", budget_base + "/symmetric-decrypt",
                          data={"blob": budget_records[0][0], "aad_hex": budget_aad}, status=503)
            check("Retained-authority outage returns no plaintext", outage is None
                  or (isinstance(outage, dict) and "plaintext_hex" not in outage))
        finally:
            unavailable.rename(checkpoint)
        check("Historical decrypt recovers after retained-authority outage", call("POST", budget_base + "/symmetric-decrypt",
              data={"blob": budget_records[0][0], "aad_hex": budget_aad})["plaintext_hex"] == budget_records[0][1].hex())
    offline(budget_restored, "backup", "restore", str(budget_archive))
    restored_counter = json.loads((budget_restored / "keys" / f"{budget_key}.json").read_text())["usage_count"]
    check("Quota rehearsal actually restored an older metadata counter", restored_counter == 2)
    # Raising the process default cannot raise the independently retained limit.
    with server(api, budget_restored, dict(budget_env, CITADEL_MANAGED_AES_DEFAULT_MAX_ENCRYPTIONS="100")) as port:
        for blob, plaintext in budget_records:
            check("Stale restore recovers the exact historical invoice", call("POST", budget_base + "/symmetric-decrypt",
                  data={"blob": blob, "aad_hex": budget_aad}) == {"plaintext_hex": plaintext.hex()})
        call("POST", budget_base + "/symmetric-encrypt", data={"plaintext_hex": "00", "aad_hex": ""}, status=400)
    retained_budget = json.loads((checkpoint / "checkpoint.sha256").read_text())["managed_aes_usage"][budget_key]
    check("Retained quota remains exhausted despite stale restore and higher default", retained_budget == {"used": 3, "limit": 3})
    check("Encrypted backup remains unchanged", hashlib.sha256(archive.read_bytes()).hexdigest() == archive_hash)
    db.close()
    return {"result": "PASS", "checks": checks, "samples": samples, "offline_commands": commands,
            "archive_sha256": archive_hash, "encryptions": encryptions,
            "retained_budget": {**retained_budget, "restored_metadata_counter": restored_counter, "raised_default": 100},
            "stale_revoked_store_startup": {"exit_code": stale.returncode, "stderr": stale.stderr[-2000:]},
            "api_sha256": hashlib.sha256(Path(api).read_bytes()).hexdigest(),
            "cli_sha256": hashlib.sha256(Path(cli).read_bytes()).hexdigest(),
            "scope": "One Linux host; SQLite stores ciphertext; encrypted backup and distinct restore; journal/checkpoint and credentials retained separately"}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="citadel-managed-aes-") as directory:
        receipt = exercise(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()), Path(directory))
    text = json.dumps(receipt, indent=2)
    print(text)
    if len(sys.argv) > 3:
        Path(sys.argv[3]).write_text(text + "\n")
