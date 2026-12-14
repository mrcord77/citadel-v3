"""Exercise signed-binary native AES import and cancellation using public fixtures."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import time

from clean_restore_guest import create, environment, prepare
from native_aes_import_fixture import wrap
from native_import_process_rehearsal import AAD, MATERIAL, PLAINTEXT, invoice
from replica_revocation import request, server


def exercise(api, cli, root):
    source = root / "state"
    previous = os.umask(0o077)
    try:
        prepare(api, cli, source)
    finally:
        os.umask(previous)
    fixture = json.loads((source / "fixture.json").read_bytes())
    env = environment(source / "root.key", source / "api-keys.json", source / "journal", source / "checkpoint")
    env["CITADEL_ENABLE_METADATA_RETIREMENT"] = "1"
    store = source / "data"
    admin = fixture["survivor"]
    checks = []

    def call(port, method, path, payload=None, expected=200, token=admin):
        status, value = request(port, method, path, token, payload)
        checks.append(dict(method=method, path=path, status=status))
        assert status == expected, (method, path, status, expected)
        return value

    with server(api, store, env) as port:
        domain = create(port, admin, "contract domain", "Domain", create(port, admin, "contract root", "Root"))
        parent = create(port, admin, "contract imports", "KeyEncrypting", domain)
        call(port, "POST", f"/api/v2/kms/keys/{parent}/retention",
             dict(action="enroll", inventory_id="contract-invoices", declared_complete=True))
        ring = f"tenants/{domain}/projects/p/locations/local/key-rings/r"
        parts = ring.split("/")
        for index in range(0, len(parts), 2):
            call(port, "POST", "/api/v2/kms/" + "/".join(parts[:index + 1]), {"id": parts[index + 1]}, 201)
    policy = source / "contract-import-policy.json"
    policy.write_text(json.dumps(dict(deployment_location="local", grants=[
        dict(principal=fixture["survivor_id"], ring=ring, parent_key=parent)
    ])))
    policy.chmod(0o600)
    env["CITADEL_KEY_HANDLE_POLICY"] = str(policy)
    with server(api, store, env) as port:
        path = f"/api/v2/kms/{ring}/native-import-jobs/contract-invoice"
        prepared = call(port, "POST", path, dict(name="contract invoice", expires_unix=int(time.time()) + 3600))
        packet = wrap(prepared["descriptor_utf8"].encode(), prepared["descriptor_sha256"], MATERIAL, now_unix=int(time.time()))
        key = prepared["descriptor"]["key_id"]
        blob = invoice(key, domain, secrets.token_bytes(12))
        observed = call(port, "GET", path)
        assert observed["phase"] == "prepared" and observed["descriptor_sha256"] == prepared["descriptor_sha256"]
        completed = call(port, "POST", path + "/submit", {"packet": packet})
        assert completed["phase"] == "completed" and completed["result"]["key_id"] == key
        read_path = f"/api/v2/kms/keys/{key}/symmetric-decrypt"
        read = dict(blob=blob, aad_hex=AAD.hex())
        assert call(port, "POST", read_path, read)["plaintext_hex"] == PLAINTEXT.hex()
        assert "plaintext_hex" not in call(port, "POST", read_path, read, 401, fixture["revoked"])
        cancelled_path = f"/api/v2/kms/{ring}/native-import-jobs/contract-cancel"
        cancelled = call(port, "POST", cancelled_path, dict(name="contract cancellation", expires_unix=int(time.time()) + 3600))
        cancelled_packet = wrap(cancelled["descriptor_utf8"].encode(), cancelled["descriptor_sha256"], MATERIAL, now_unix=int(time.time()))
        assert call(port, "DELETE", cancelled_path)["phase"] == "cancelled"
    with server(api, store, env) as port:
        assert call(port, "GET", cancelled_path)["phase"] == "cancelled"
        call(port, "POST", cancelled_path + "/submit", {"packet": cancelled_packet}, 409)
        assert call(port, "POST", read_path, read)["plaintext_hex"] == PLAINTEXT.hex()
    return dict(result="PASS", http=checks, exact_invoice=True, cancellation_survives_restart=True,
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),
                cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest())
