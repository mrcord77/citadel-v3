"""Qualify customer-origin AES invoices through the production HTTP server, native backup and offline master rekey."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from clean_restore_guest import backup_command, create, environment, prepare
from native_aes_import_fixture import wrap
from native_import_process_rehearsal import AAD, MATERIAL, PLAINTEXT, invoice
from replica_revocation import request, server


def exercise(api, cli, helper, directory):
    source = directory / "state"
    previous_mask = os.umask(0o077)
    try:
        prepare(api, cli, source)
    finally:
        os.umask(previous_mask)
    fixture = json.loads((source / "fixture.json").read_bytes())
    master = source / "root.key"
    env = environment(master, source / "api-keys.json", source / "journal", source / "checkpoint")
    env["CITADEL_ENABLE_METADATA_RETIREMENT"] = "1"
    store = source / "data"
    admin = fixture["survivor"]
    observations = []

    def call(port, method, path, body=None, expected=200, token=admin):
        status, result = request(port, method, path, token, body)
        observations.append(dict(method=method, path=path, status=status))
        assert status == expected, (method, path, status, expected)
        return result

    with server(api, store, env) as port:
        domain = create(port, admin, "customer", "Domain", create(port, admin, "source", "Root"))
        parent = create(port, admin, "customer imports", "KeyEncrypting", domain)
        call(port, "POST", f"/api/v2/kms/keys/{parent}/retention",
             dict(action="enroll", inventory_id="customer-invoices", declared_complete=True))
        ring = f"tenants/{domain}/projects/p/locations/local/key-rings/r"
        parts = ring.split("/")
        for i in range(0, len(parts), 2):
            call(port, "POST", "/api/v2/kms/" + "/".join(parts[:i+1]), {"id": parts[i+1]}, 201)
    policy = source / "import-policy.json"
    policy.write_text(json.dumps(dict(deployment_location="local", grants=[
        dict(principal=fixture["survivor_id"], ring=ring, parent_key=parent)])))
    env["CITADEL_KEY_HANDLE_POLICY"] = str(policy)
    jobs = []
    with server(api, store, env) as port:
        for name in ("already-published", "pending-at-rekey"):
            path = f"/api/v2/kms/{ring}/native-import-jobs/{name}"
            prepared = call(port, "POST", path, dict(name=name, expires_unix=int(time.time())+3600))
            packet = wrap(prepared["descriptor_utf8"].encode(), prepared["descriptor_sha256"],
                          MATERIAL, now_unix=int(time.time()))
            key = prepared["descriptor"]["key_id"]
            blob = invoice(key, domain, secrets.token_bytes(12))
            jobs.append((path, packet, key, blob, prepared["descriptor_sha256"]))
        result = call(port, "POST", jobs[0][0]+"/submit", {"packet": jobs[0][1]})
        assert result["result"]["key_id"] == jobs[0][2]

    def read_invoice(port, job):
        _, _, kid, blob, _ = job
        path = f"/api/v2/kms/keys/{kid}/symmetric-decrypt"
        payload = dict(blob=blob, aad_hex=AAD.hex())
        assert call(port, "POST", path, payload)["plaintext_hex"] == PLAINTEXT.hex()
        denied = call(port, "POST", path, payload, 401, fixture["revoked"])
        assert "plaintext_hex" not in denied

    with server(api, store, env) as port:
        read_invoice(port, jobs[0])
    archive = source / "customer-native.ctdlbak"
    backup_command(cli, store, env, "create-native", archive)
    old_archive = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = source / "rekey.json"
    inventory = json.loads(manifest.read_bytes())
    inventory["backups"].append(str(archive))
    manifest.write_text(json.dumps(inventory))
    old = master.read_bytes()
    next_file = source / "next.key"
    next_file.write_bytes(secrets.token_bytes(32))
    next_file.chmod(0o600)
    coordinator = Path(__file__).resolve().parents[1] / "offline_master_rekey.py"
    for step in ("prepare", "commit", "verify"):
        cmd = [sys.executable, str(coordinator), step, str(manifest)]
        if step == "prepare":
            cmd += ["--helper", str(helper), "--tokens", str(source/"tokens.json")]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)
        if proc.returncode:
            # The coordinator emits paths and diagnostics, but never copy a credential into CI output.
            detail = proc.stderr
            for secret in (admin, fixture["revoked"], old.hex(), next_file.read_bytes().hex()):
                detail = detail.replace(secret, "[redacted]")
            raise RuntimeError(f"offline {step} failed: {detail[-1200:]}")
    assert master.read_bytes() == next_file.read_bytes() and master.read_bytes() != old
    assert hashlib.sha256(archive.read_bytes()).hexdigest() != old_archive
    with server(api, store, env) as port:
        read_invoice(port, jobs[0])
        pending = call(port, "GET", jobs[1][0])
        assert pending["phase"] == "prepared" and pending["descriptor_sha256"] == jobs[1][4]
    store.rename(source / "offline-old-store")
    restored = source / "restored"
    backup_command(cli, restored, env, "restore-native", archive)
    with server(api, restored, env) as port:
        read_invoice(port, jobs[0])
        path, packet, kid, _, _ = jobs[1]
        assert call(port, "POST", path+"/submit", {"packet": packet})["result"]["key_id"] == kid
        read_invoice(port, jobs[1])
    return dict(result="PASS", scope="one software store and its declared archives, retained credentials and authority",
                api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(), declared_archives=len(inventory["backups"]),
                native_archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), http=observations)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "cli", "helper", "receipt"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="citadel-import-rekey-") as d:
        receipt = exercise(args.api.resolve(), args.cli.resolve(), args.helper.resolve(), Path(d))
    args.receipt.write_text(json.dumps(receipt, indent=2)+"\n")
