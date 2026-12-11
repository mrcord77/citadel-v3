"""Prepare or recover a synthetic keystore using an explicit recovery package.

The prepare guest owns /source. The restore guest receives only /package and
the selected executables. The package includes synthetic credentials and key
material, so retain it privately and publish only hashes and serial output.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import time

from replica_revocation import request, server


def environment(root, credentials, journal, checkpoint, token=None):
    env = {key: value for key, value in os.environ.items() if not key.startswith("CITADEL_")}
    env.update(CITADEL_PROFILE="local-pilot", CITADEL_ROOT_KEY_FILE=str(root),
               CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
               CITADEL_REVOCATION_DIR=str(journal),
               CITADEL_CHECKPOINT_DIR=str(checkpoint), CITADEL_RATE_LIMIT_BURST="10000")
    if credentials.exists():
        env["CITADEL_API_KEYS_PATH"] = str(credentials)
    if token:
        env["CITADEL_API_KEY_HASH"] = hmac.new(root.read_bytes(), token.encode(), hashlib.sha256).hexdigest()
    if Path("/recurring-rotation-test").exists():
        env["CITADEL_ENABLE_SCHEDULED_ROTATION"] = "1"
    return env


def backup_command(cli, data, env, *args, success=True):
    # The CLI currently accepts the custody key through its environment.
    cli_env = dict(env, CITADEL_DATA_DIR=str(data),
                   CITADEL_MASTER_KEY=Path(env["CITADEL_ROOT_KEY_FILE"]).read_bytes().hex())
    cli_env.pop("CITADEL_PROFILE", None)
    proc = subprocess.run([cli, "backup", *map(str, args)], env=cli_env,
                          capture_output=True, timeout=30)
    assert (proc.returncode == 0) == success, (args, proc.returncode, proc.stderr.decode())


def create(port, token, name, kind, parent=None):
    value = dict(name=name, key_type=kind)
    if parent:
        value["parent_id"] = parent
    status, result = request(port, "POST", "/api/keys", token, value)
    assert status == 201, result
    kid = result["key_id"]
    assert request(port, "POST", f"/api/keys/{kid}/activate", token, {})[0] == 200
    return kid


def prepare(api, cli, source):
    source.mkdir(mode=0o700)
    root = source / "root.key"
    root.write_bytes(secrets.token_bytes(32))
    root.chmod(0o600)
    journal, checkpoint = source / "journal", source / "checkpoint"
    journal.mkdir()
    checkpoint.mkdir()
    credentials, data = source / "api-keys.json", source / "data"
    bootstrap = secrets.token_hex(32)
    env = environment(root, credentials, journal, checkpoint, bootstrap)
    backup_command(cli, data, env, "init-revocations")
    with server(api, data, env) as port:
        top = create(port, bootstrap, "restore-root", "Root")
        domain = create(port, bootstrap, "restore-domain", "Domain", top)
        kek = create(port, bootstrap, "restore-kek", "KeyEncrypting", domain)
        control = create(port, bootstrap, "restore-control", "DataEncrypting", kek)
        terminal = create(port, bootstrap, "restore-revoked", "DataEncrypting", kek)
        records = []
        credential_probes = []
        for kid in (control, terminal):
            # Every backup gets a unique unread envelope to preserve replay rules.
            for index in range(2):
                plain = f"clean VM restore {index} {secrets.token_hex(32)}\n\u03bb"
                status, blob = request(port, "POST", f"/api/keys/{kid}/encrypt", bootstrap,
                                       dict(plaintext=plain, aad="archive", context="clean-restore"))
                assert status == 200, blob
                records.append(dict(key=kid, archive=index, plaintext=plain, blob=blob))
        for index in range(3):
            status, blob = request(port, "POST", f"/api/keys/{control}/encrypt", bootstrap,
                                   dict(plaintext="revoked credential probe " + secrets.token_hex(32),
                                        aad="archive", context="clean-restore"))
            assert status == 200, blob
            credential_probes.append(blob)
        probes = {}
        for name in ("consumed", "live"):
            plain = name + " cutover canary " + secrets.token_hex(32)
            status, blob = request(port, "POST", f"/api/keys/{control}/encrypt", bootstrap,
                                   dict(plaintext=plain, aad="archive", context="clean-restore"))
            assert status == 200, blob
            probes[name] = dict(plaintext=plain, blob=blob)
        status, result = request(port, "POST", "/api/auth/keys", bootstrap,
                                 dict(name="recovery-admin", scopes=["admin"]))
        assert status == 201, result
        survivor, survivor_id = result["api_key"], result["key_id"]
        status, body = request(port, "POST", "/api/decrypt", survivor,
                               dict(blob=probes["consumed"]["blob"], aad="archive", context="clean-restore"))
        assert status == 200 and body["plaintext"] == probes["consumed"]["plaintext"]
    shutil.move(data / "api-keys.json", credentials)
    credentials.chmod(0o600)
    env = environment(root, credentials, journal, checkpoint)
    native_handle = None
    native_package = Path("/native-package-test").exists()
    if native_package:
        with server(api, data, env) as port:
            prefix = "/api/v2/kms/tenants"
            for collection, identifier in [(prefix, domain), (prefix + f"/{domain}/projects", "billing"),
                (prefix + f"/{domain}/projects/billing/locations", "lab-a"),
                (prefix + f"/{domain}/projects/billing/locations/lab-a/key-rings", "invoices")]:
                status, body = request(port, "POST", collection, survivor, {"id": identifier})
                assert status == 201, body
            status, identity = request(port, "POST", "/api/auth/keys", survivor,
                {"name":"invoice-workload", "scopes":["key-handle"], "allowed_domains":[domain]})
            assert status == 201, identity
        ring = f"tenants/{domain}/projects/billing/locations/lab-a/key-rings/invoices"
        policy = source / "handle-policy.json"
        policy.write_text(json.dumps({"deployment_location":"lab-a", "grants":[
            {"principal":identity["key_id"], "ring":ring, "parent_key":kek}]}))
        env["CITADEL_KEY_HANDLE_POLICY"] = str(policy)
        handle_path = "/api/v2/kms/" + ring + "/key-handles/invoice-store"
        invoice = b"fresh kernel invoice 306\0USD\xff"
        with server(api, data, env) as port:
            status, handle = request(port, "POST", handle_path, identity["api_key"], {})
            assert status == 200, handle
            status, ciphertext = request(port, "POST", handle_path + "/encrypt", identity["api_key"],
                {"plaintext_hex":invoice.hex(),"aad_hex":""})
            assert status == 200, ciphertext
        native_handle = dict(path=handle_path, token=identity["api_key"], key_id=handle["key_id"],
                             plaintext_hex=invoice.hex(), blob=ciphertext)
    rotation_policy = None
    if Path("/recurring-rotation-test").exists():
        with server(api, data, env) as port:
            status, primary = request(port, "GET", f"/api/v2/kms/keys/{control}/primary", survivor)
            assert status == 200, primary
            policy = dict(operation_id="fresh-vm-recurring-" + secrets.token_hex(8),
                          expected_revision=primary["primary_revision"],
                          rotate_at=datetime.fromtimestamp(int(time.time()) + 3600, timezone.utc).isoformat(),
                          period_seconds=86400)
            status, result = request(port, "POST", f"/api/v2/kms/keys/{control}/rotation-schedule", survivor, policy)
            assert status == 200 and result["schedule"]["recurrence"]["completed_rotations"] == 0, result
            rotation_policy = result["schedule"]
    backups = [source / f"retained-{index}.ctdlbak" for index in range(2)]
    for path in backups:
        backup_command(cli, data, env, "create-native" if native_package else "create", path)
    with server(api, data, env) as port:
        assert request(port, "POST", f"/api/keys/{terminal}/revoke", survivor,
                       dict(reason="clean restore fixture"))[0] == 200
        assert request(port, "DELETE", "/api/auth/keys/ck_bootstrap", survivor)[0] == 200
        assert request(port, "GET", "/api/auth/keys", bootstrap)[0] == 401
    fixture = dict(survivor=survivor, survivor_id=survivor_id, revoked=bootstrap,
                   control=control, terminal=terminal, records=records,
                   credential_probes=credential_probes, probes=probes, native_handle=native_handle,
                   rotation_policy=rotation_policy)
    (source / "fixture.json").write_text(json.dumps(fixture))
    active_tokens = {survivor_id: survivor}
    if native_handle:
        active_tokens[identity["key_id"]] = identity["api_key"]
    (source / "tokens.json").write_text(json.dumps(active_tokens))
    manifest = dict(data_dir=str(data), master=str(root), next_master=str(source / "next.key"),
                    credentials=str(credentials), backups=list(map(str, backups)))
    (source / "rekey.json").write_text(json.dumps(manifest))
    print("RESTORE_PREPARED exact_records=4 retained_backups=2 credential_revoked=true", flush=True)


def export_package(source, package, api, cli):
    fixture = json.loads((source / "fixture.json").read_text())
    env = environment(source / "root.key", source / "api-keys.json",
                      source / "journal", source / "checkpoint")
    with server(api, source / "data", env) as port:
        status, body = request(port, "POST", "/api/decrypt", fixture["revoked"],
                               dict(blob=fixture["credential_probes"][2], aad="archive", context="clean-restore"))
        assert status == 401 and "plaintext" not in body, status
        status, body = request(port, "POST", "/api/decrypt", fixture["survivor"],
                               dict(blob=fixture["probes"]["live"]["blob"], aad="archive", context="clean-restore"))
        assert status == 200 and body["plaintext"] == fixture["probes"]["live"]["plaintext"], status
    print("LIVE_CUTOVER_PASS exact=true revoked_credential_denied=true", flush=True)
    if Path("/audit-witness-enabled").exists():
        witness = Path("/witness/observation")
        witness.mkdir(mode=0o700)
        log = "citadel-audit.jsonl"
        shutil.copy2(source / "data" / log, witness / log)
        subprocess.run(["python3", "/publish_audit_checkpoint.py", "init", "--cli", cli,
                        "--snapshot", str(source / "data"), "--checkpoint", str(witness / "checkpoint.json")],
                       check=True)
    package.mkdir(mode=0o700)
    for name in ("root.key", "api-keys.json", "fixture.json", "journal", "checkpoint",
                 "retained-0.ctdlbak", "retained-1.ctdlbak"):
        item = source / name
        if item.is_dir():
            shutil.copytree(item, package / name)
        else:
            shutil.copy2(item, package / name)
    if fixture.get("native_handle"):
        shutil.copy2(source / "handle-policy.json", package / "handle-policy.json")
    shutil.copy2(source / "data" / "replay.json", package / "replay.json")
    hashes = {str(path.relative_to(package)): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in sorted(package.rglob("*")) if path.is_file()}
    (package / "inventory.json").write_text(json.dumps(hashes, indent=2))
    print("RESTORE_PACKAGE_EXPORTED files=" + str(len(hashes)), flush=True)


def restore(api, cli, package):
    assert not Path("/source").exists(), "source disk must be absent in recovery guest"
    hashes = json.loads((package / "inventory.json").read_text())
    actual = {str(path.relative_to(package)) for path in package.rglob("*") if path.is_file()}
    assert actual == set(hashes) | {"inventory.json"}, "unexpected package contents"
    for name, digest in hashes.items():
        assert hashlib.sha256((package / name).read_bytes()).hexdigest() == digest, name
    fixture = json.loads((package / "fixture.json").read_text())
    for index in range(2):
        work = Path(f"/tmp/recovered-{index}")
        work.mkdir(mode=0o700)
        for name in ("root.key", "api-keys.json", "journal", "checkpoint"):
            item = package / name
            if item.is_dir():
                shutil.copytree(item, work / name)
            else:
                shutil.copy2(item, work / name)
        env = environment(work / "root.key", work / "api-keys.json",
                          work / "journal", work / "checkpoint")
        native_handle = fixture.get("native_handle")
        if native_handle:
            shutil.copy2(package / "handle-policy.json", work / "handle-policy.json")
            env["CITADEL_KEY_HANDLE_POLICY"] = str(work / "handle-policy.json")
        data = work / "data"
        restore_action = "restore-native" if native_handle else "restore"
        backup_command(cli, data, env, restore_action, package / f"retained-{index}.ctdlbak")
        shutil.copy2(package / "replay.json", data / "replay.json")
        witness = Path("/witness/observation")
        if Path("/audit-witness-enabled").exists():
            assert os.statvfs(witness).f_flag & os.ST_RDONLY
            env["CITADEL_AUDIT_CHECKPOINT_PATH"] = str(witness / "checkpoint.json")
            log = data / "citadel-audit.jsonl"
            current = (witness / log.name).read_bytes()
            lines = current.splitlines(keepends=True)
            assert len(lines) > 1
            log.unlink(missing_ok=True)
            for prefix in (None, b"".join(lines[:-1])):
                if prefix is not None:
                    log.write_bytes(prefix)
                attempt = subprocess.run([api], env=dict(env, CITADEL_DATA_DIR=str(data), CITADEL_PORT="0"),
                                         capture_output=True, timeout=10)
                assert attempt.returncode == 1 and b"audit chain recovery failed" in attempt.stderr.lower(), (attempt.returncode, attempt.stderr)
                assert (log.read_bytes() if log.exists() else None) == prefix
            log.write_bytes(current)
        with server(api, data, env) as port:
            if fixture.get("rotation_policy"):
                status, result = request(port, "GET", f"/api/v2/kms/keys/{fixture['control']}/rotation-schedule", fixture["survivor"])
                assert status == 200 and result["schedule"] == fixture["rotation_policy"], result
                print(f"RECURRING_CLEAN_RESTORE_PASS archive={index} same_policy=true source_disk_absent=true", flush=True)
            if native_handle:
                status, handle = request(port, "POST", native_handle["path"], native_handle["token"], {})
                assert status == 200 and handle["key_id"] == native_handle["key_id"], (status, handle)
                status, body = request(port, "POST", native_handle["path"] + "/decrypt", native_handle["token"],
                    {"blob":native_handle["blob"], "aad_hex":""})
                assert status == 200 and body == {"plaintext_hex":native_handle["plaintext_hex"]}, (status, body)
                print(f"NATIVE_HANDLE_CLEAN_RESTORE_PASS archive={index} exact=true source_disk_absent=true", flush=True)
            assert request(port, "GET", "/api/auth/keys", fixture["revoked"])[0] == 401
            status, body = request(port, "POST", "/api/decrypt", fixture["revoked"],
                                   dict(blob=fixture["credential_probes"][index], aad="archive", context="clean-restore"))
            assert status == 401 and "plaintext" not in body, status
            assert request(port, "GET", "/api/auth/keys", fixture["survivor"])[0] == 200
            for name in ("consumed", "live"):
                status, body = request(port, "POST", "/api/decrypt", fixture["survivor"],
                                       dict(blob=fixture["probes"][name]["blob"], aad="archive", context="clean-restore"))
                assert status == 400 and "plaintext" not in body, (status, body)
            for record in fixture["records"]:
                if record["archive"] != index:
                    continue
                status, body = request(port, "POST", "/api/decrypt", fixture["survivor"],
                                       dict(blob=record["blob"], aad="archive", context="clean-restore"))
                if record["key"] == fixture["control"]:
                    assert status == 200 and body["plaintext"].encode() == record["plaintext"].encode(), status
                else:
                    assert status in (400, 403, 404) and "plaintext" not in body, status
        if Path("/audit-witness-enabled").exists():
            print(f"AUDIT_WITNESS_RESTORE archive={index} missing=denied stale=denied current=accepted", flush=True)
        # Credentials must remain denied after reopening the service too.
        with server(api, data, env) as port:
            assert request(port, "GET", "/api/auth/keys", fixture["revoked"])[0] == 401
            assert request(port, "GET", "/api/auth/keys", fixture["survivor"])[0] == 200
        # A matched control omits only replay claims. These exact ciphertexts
        # must now decrypt, identifying the cause of their prior denials despite
        # the API's intentionally uniform public error message.
        without_claims = work / "no-replay-control"
        backup_command(cli, without_claims, env, restore_action, package / f"retained-{index}.ctdlbak")
        if Path("/audit-witness-enabled").exists():
            shutil.copy2(witness / "citadel-audit.jsonl", without_claims / "citadel-audit.jsonl")
        with server(api, without_claims, env) as port:
            for name in ("consumed", "live"):
                status, body = request(port, "POST", "/api/decrypt", fixture["survivor"],
                                       dict(blob=fixture["probes"][name]["blob"], aad="archive", context="clean-restore"))
                assert status == 200 and body["plaintext"] == fixture["probes"][name]["plaintext"], status
        print(f"REPLAY_CONTROL_PASS archive={index} retained_claims_denied=true omitted_claims_accept=true", flush=True)
        print(f"CLEAN_RESTORE_PASS archive={index} exact=true revoked_key_denied=true "
              "revoked_credential_denied=true restart_denied=true replay_denied=true source_disk_absent=true", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "export", "restore"))
    parser.add_argument("--api", default="/bin/citadel-api")
    parser.add_argument("--cli", default="/bin/citadel")
    parser.add_argument("--source", type=Path, default=Path("/source/state"))
    parser.add_argument("--package", type=Path, default=Path("/package/recovery"))
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("assertions must be enabled")
    os.umask(0o077)
    if args.phase == "prepare":
        prepare(args.api, args.cli, args.source)
    elif args.phase == "export":
        export_package(args.source, args.package, args.api, args.cli)
    else:
        restore(args.api, args.cli, args.package)
