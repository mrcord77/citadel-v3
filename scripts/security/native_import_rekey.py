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
import urllib.error
import urllib.request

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
        for endpoint in (jobs[0][0], jobs[0][0] + "/submit"):
            for media, expected in (("text/plain", 415), ("application/json", 422)):
                req = urllib.request.Request(f"http://127.0.0.1:{port}{endpoint}", data=b"[]",
                                             headers={"Authorization": "Bearer " + admin, "Content-Type": media})
                try:
                    with urllib.request.urlopen(req, timeout=10):
                        raise AssertionError("malformed import request was accepted")
                except urllib.error.HTTPError as error:
                    with error:
                        assert error.code == expected and error.headers.get_content_type() == "text/plain"
                        assert error.read()
                observations.append(dict(method="POST", path=endpoint, media_type=media, status=expected))
        assert call(port, "GET", jobs[0][0])["descriptor_sha256"] == jobs[0][4]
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
    def archive_inventory():
        cmd = [str(cli), "backup", "wrapping-inventory", str(archive)]
        actual = dict(env, CITADEL_DATA_DIR=str(store), CITADEL_MASTER_KEY=master.read_bytes().hex())
        result = subprocess.run(cmd, env=actual, check=True, capture_output=True, timeout=30)
        report = json.loads(result.stdout)
        assert report["archive_sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
        assert {v["key_id"]: v["phase"] for v in report["native_imports"]} == {
            jobs[0][2]: "completed", jobs[1][2]: "prepared"}
        assert all(v["parent_id"] == parent and v["retained_wrapping_version"] == 1 and
                   set(v) == {"key_id","job_id","phase","parent_id","retained_wrapping_version"}
                   for v in report["native_imports"])
        assert all(set(v) <= {"key_id","version","mode","parent_id","parent_version","xwing_version","hqc_version"}
                   for v in report["versions"])
        wrong = dict(actual, CITADEL_MASTER_KEY=secrets.token_hex(32))
        refused = subprocess.run(cmd, env=wrong, capture_output=True, timeout=30)
        assert refused.returncode != 0 and not refused.stdout
        return report

    before_inventory = archive_inventory()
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
    after_inventory = archive_inventory()
    assert before_inventory["native_imports"] == after_inventory["native_imports"]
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
                native_archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                public_archive_inventory=True, retained_import_versions=[v["retained_wrapping_version"] for v in after_inventory["native_imports"]], http=observations)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "cli", "helper", "receipt"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="citadel-import-rekey-") as d:
        receipt = exercise(args.api.resolve(), args.cli.resolve(), args.helper.resolve(), Path(d))
    args.receipt.write_text(json.dumps(receipt, indent=2)+"\n")
