"""Qualify raw AES-GCM against OpenSSL EVP and retained lifecycle recovery."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time

from replica_revocation import request, server


def exercise(api, cli, fixture_helper, reference, root, recovery_package=None):
    checks, commands, samples = [], [], []
    check_lock = threading.Lock()
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    live, restored, journal, checkpoint, authority = [root / n for n in ("live", "restored", "journal", "checkpoint", "authority")]
    for directory in (live, journal, checkpoint, authority):
        directory.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_REVOCATION_DIR=str(journal), CITADEL_CHECKPOINT_DIR=str(checkpoint),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        with check_lock:
            checks.append(label)
        print("PASS", label, flush=True)

    def offline(directory, *arguments):
        result = subprocess.run([cli, *arguments], env=dict(env, CITADEL_DATA_DIR=str(directory)), capture_output=True, text=True, timeout=60)
        commands.append(dict(arguments=list(arguments), exit=result.returncode, stdout=result.stdout, stderr=result.stderr))
        if result.returncode:
            raise RuntimeError("offline command failed: " + result.stderr)

    def call(method, path, token=None, body=None, expected=200):
        status, result = request(port, method, path, admin if token is None else token, body)
        check(method + " " + path + " returns " + str(expected), status == expected)
        return result

    def key(kind, parent=None, activate=True):
        body = dict(name="raw-gcm-rehearsal", key_type=kind)
        if parent:
            body["parent_id"] = parent
        kid = call("POST", "/api/keys", body=body, expected=201)["key_id"]
        if activate:
            call("POST", f"/api/keys/{kid}/activate", body={})
        return kid

    def credential(scopes, domain, validity=None):
        body = dict(name="raw-role", scopes=scopes, allowed_domains=[domain])
        if validity:
            body["validity"] = validity
        return call("POST", "/api/auth/keys", body=body, expected=201)

    def base(kid):
        return f"/api/v2/kms/keys/{kid}"

    def encrypt(kid, version, plaintext, aad, token=None):
        blob = call("POST", base(kid) + "/raw-encrypt", token, dict(key_version=version, plaintext_hex=plaintext.hex(), aad_hex=aad.hex()))
        check("exact raw ciphertext contract", set(blob) == {"algorithm", "key_id", "key_version", "iv_hex", "ciphertext_hex", "tag_hex"}
              and blob["key_id"] == kid and blob["key_version"] == version
              and len(bytes.fromhex(blob["iv_hex"])) == 12 and len(bytes.fromhex(blob["tag_hex"])) == 16
              and len(bytes.fromhex(blob["ciphertext_hex"])) == len(plaintext))
        return blob

    def decrypt(blob, aad, plaintext, token=None):
        result = call("POST", base(blob["key_id"]) + "/raw-decrypt", token, dict(blob=blob, aad_hex=aad.hex()))
        check("exact raw plaintext bytes recovered", result == dict(plaintext_hex=plaintext.hex()))

    def deny(blob, aad, token=None, expected=400):
        result = call("POST", base(blob["key_id"]) + "/raw-decrypt", token, dict(blob=blob, aad_hex=aad.hex()), expected)
        check("denied raw decrypt withholds plaintext", isinstance(result, dict) and "plaintext_hex" not in result)
        if expected == 400:
            check("opaque raw decrypt failure", result == {"error": "operation failed"})

    wire = root / "wire"
    wire.mkdir()
    wire_count = 0

    def independent(mode, key_hex, iv_hex, message, aad, tag=None, success=True):
        nonlocal wire_count
        wire_count += 1
        folder = wire / str(wire_count)
        folder.mkdir()
        (folder / "message").write_bytes(message)
        (folder / "aad").write_bytes(aad)
        args = [reference, mode, key_hex, iv_hex, str(folder / "message"), str(folder / "aad"), str(folder / "output")]
        if tag is not None:
            args.append(tag)
        result = subprocess.run(args, capture_output=True, text=True, timeout=15)
        check("OpenSSL EVP " + mode + " expected outcome", (result.returncode == 0) == success)
        if success:
            return (folder / "output").read_bytes(), result.stdout.strip()
        check("OpenSSL authentication failure publishes no plaintext file", not (folder / "output").exists())
        return None, None

    offline(live, "backup", "init-revocations")
    with server(api, live, env):
        pass
    (live / "api-keys.json").rename(authority / "credentials.json")
    env["CITADEL_API_KEYS_PATH"] = str(authority / "credentials.json")
    with server(api, live, env) as port:
        domain = key("Domain", key("Root"))
        other = key("Domain", key("Root"))
        kek = key("KeyEncrypting", domain)
        destination = key("KeyEncrypting", domain)
        raw_keys = {128: key("raw-aes128-gcm", kek, False), 256: key("raw-aes256-gcm", kek, False)}
        managed = key("Symmetric", kek)
        terminal = key("raw-aes128-gcm", kek)
        writer = credential(["data-encrypt"], domain)["api_key"]
        original_reader = credential(["data-decrypt"], domain)
        reader = original_reader["api_key"]
        survivor = credential(["data-decrypt"], domain)["api_key"]
        foreign = credential(["data-decrypt"], other)["api_key"]
        manager = credential(["manage"], domain)["api_key"]
    known = {128: "11754cd72aec309bf52f7687212e8957", 256: "00" * 32}
    for bits, kid in raw_keys.items():
        result = subprocess.run([fixture_helper, str(live), kid, known[bits]], env=env, capture_output=True, text=True, timeout=30)
        check("unused pending fixture remains wrapped under native KEK", result.returncode == 0)
    recovery_records = []
    with server(api, live, env) as port:
        for bits, kid in raw_keys.items():
            call("POST", f"/api/keys/{kid}/activate", body={})
            check("published raw algorithm matches immutable key size", call("GET", base(kid) + "/versions/1")["inventory"] == dict(purpose="raw-symmetric-encryption", algorithm=f"aes{bits}-gcm"))
            for plaintext, aad in [(b"", b""), (bytes(range(256)), b"binary\x00AAD\xff"), (b"invoice with AAD", b""), (b"", b"nonempty AAD")]:
                blob = encrypt(kid, 1, plaintext, aad, writer)
                computed, tag = independent("encrypt", known[bits], blob["iv_hex"], plaintext, aad)
                check("service raw ciphertext and tag equal independent OpenSSL EVP", computed.hex() == blob["ciphertext_hex"] and tag == blob["tag_hex"])
                recovered, _ = independent("decrypt", known[bits], blob["iv_hex"], bytes.fromhex(blob["ciphertext_hex"]), aad, blob["tag_hex"])
                check("independent client recovers exact service plaintext", recovered == plaintext)
                independent("decrypt", known[bits], blob["iv_hex"], bytes.fromhex(blob["ciphertext_hex"]), aad + b"changed", blob["tag_hex"], False)
                client_iv = secrets.token_bytes(12).hex()
                client_cipher, client_tag = independent("encrypt", known[bits], client_iv, plaintext, aad)
                client_blob = dict(algorithm=f"aes{bits}-gcm", key_id=kid, key_version=1, iv_hex=client_iv, ciphertext_hex=client_cipher.hex(), tag_hex=client_tag)
                decrypt(client_blob, aad, plaintext, reader)
                decrypt(blob, aad, plaintext, reader)
                for field in ("iv_hex", "tag_hex", "ciphertext_hex"):
                    altered = dict(blob)
                    value = bytes.fromhex(altered[field])
                    altered[field] = (bytes([value[0] ^ 1]) + value[1:]).hex() if value else "00"
                    deny(altered, aad, reader)
                deny(blob, aad + b"changed", reader)
                deny(dict(blob, key_version=2), aad, reader)
                deny(dict(blob, algorithm="aes256-gcm" if bits == 128 else "aes128-gcm"), aad, reader)
                deny(dict(blob, key_id=managed), aad, reader)
                deny(dict(blob, tag_hex=blob["tag_hex"][:-2]), aad, reader)
                deny(dict(blob, iv_hex=blob["iv_hex"][:-2]), aad, reader)
                recovery_records.append(dict(blob=blob, aad_hex=aad.hex(), plaintext_hex=plaintext.hex()))
            samples.append(blob)
            deny(blob, aad, writer, 403)
            deny(blob, aad, foreign)
            deny(blob, aad, manager, 403)
            call("POST", base(kid) + "/raw-encrypt", reader, dict(key_version=1, plaintext_hex="", aad_hex=""), 403)
            call("POST", base(managed) + "/raw-encrypt", writer, dict(key_version=1, plaintext_hex="", aad_hex=""), 400)
            call("POST", base(kid) + "/symmetric-encrypt", writer, dict(plaintext_hex="", aad_hex=""), 400)
            for bad in [dict(plaintext_hex="", aad_hex=""), dict(key_version=0, plaintext_hex="", aad_hex=""), dict(key_version=1, plaintext_hex="0", aad_hex=""), dict(key_version=1, plaintext_hex="", aad_hex="", iv_hex="00" * 12)]:
                call("POST", base(kid) + "/raw-encrypt", writer, bad, 400)
            largest = bytes(range(256)) * 256
            large = encrypt(kid, 1, largest, largest, writer)
            computed, tag = independent("encrypt", known[bits], large["iv_hex"], largest, largest)
            check("maximum-size raw inputs exactly match independent provider", computed.hex() == large["ciphertext_hex"] and tag == large["tag_hex"])
            decrypt(large, largest, largest, reader)
            call("POST", base(kid) + "/raw-encrypt", writer, dict(key_version=1, plaintext_hex=(largest+b"\x00").hex(), aad_hex=""), 413)
            call("POST", base(kid) + "/raw-encrypt", writer, dict(key_version=1, plaintext_hex="", aad_hex=(largest+b"\x00").hex()), 413)
            with ThreadPoolExecutor(max_workers=6) as pool:
                concurrent = list(pool.map(lambda _: encrypt(kid, 1, b"same concurrent message", b"", writer), range(12)))
            check("concurrent raw encryption returns distinct IVs", len({b["iv_hex"] for b in concurrent}) == 12)
            call("POST", base(kid) + "/rotate", body=dict(expected_revision=0))
            current = encrypt(kid, 2, b"new version invoice", b"versioned", writer)
            decrypt(current, b"versioned", b"new version invoice", reader)
            deny(dict(current, key_version=1), b"versioned", reader)
            deny(dict(blob, key_version=2), aad, reader)
            decrypt(recovery_records[-1]["blob"], aad, bytes.fromhex(recovery_records[-1]["plaintext_hex"]), reader)
            call("POST", base(kid) + "/versions/1/state", body=dict(disabled=True, expected_revision=1))
            deny(blob, aad, reader)
            call("POST", base(kid) + "/raw-encrypt", writer, dict(key_version=1, plaintext_hex="", aad_hex=""), 400)
            call("POST", base(kid) + "/versions/1/state", body=dict(disabled=False, expected_revision=2))
            decrypt(blob, aad, b"", reader)
            recovery_records.append(dict(blob=current, aad_hex=b"versioned".hex(), plaintext_hex=b"new version invoice".hex()))
        call("POST", f"/api/keys/{kek}/rotate", body={})
        for record in recovery_records:
            decrypt(record["blob"], bytes.fromhex(record["aad_hex"]), bytes.fromhex(record["plaintext_hex"]), survivor)
        terminal_blob = encrypt(terminal, 1, b"terminal invoice", b"terminal")
        expires = datetime.now(timezone.utc) + timedelta(seconds=2)
        temporary_writer = credential(["data-encrypt"], domain, dict(expires_at=expires.isoformat()))["api_key"]
        body = json.dumps(dict(key_version=2, plaintext_hex="00", aad_hex="")).encode()
        with socket.create_connection(("127.0.0.1", port)) as stream:
            stream.settimeout(12)
            stream.sendall((f"POST {base(raw_keys[128])}/raw-encrypt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {temporary_writer}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode())
            time.sleep(2.2)
            stream.sendall(body)
            response = bytearray()
            while True:
                part = stream.recv(4096)
                if not part: break
                response.extend(part)
        check("credential expiring during body admission returns no ciphertext", bytes(response).split(b" ")[1] in (b"400", b"401", b"403") and b'"ciphertext_hex"' not in response)
        audit_file = live / "citadel-audit.jsonl"
        held_audit = root / "held-audit"
        audit_file.rename(held_audit)
        audit_file.mkdir()
        try:
            code, result = request(port, "POST", base(raw_keys[128]) + "/raw-encrypt", writer, dict(key_version=2, plaintext_hex="00", aad_hex=""))
            check("unavailable required audit withholds raw encryption", code != 200 and (not isinstance(result,dict) or "ciphertext_hex" not in result))
            code, result = request(port, "POST", base(raw_keys[128]) + "/raw-decrypt", reader, dict(blob=recovery_records[0]["blob"], aad_hex=""))
            check("unavailable required audit withholds raw plaintext", code != 200 and (not isinstance(result,dict) or "plaintext_hex" not in result))
        finally:
            audit_file.rmdir()
            held_audit.rename(audit_file)
    archive = root / "raw.ctdlbak"
    offline(live, "key", "generate", "--name", "cli-raw-key", "--key-type", "raw-aes128-gcm", "--parent", destination, "--policy", "default-raw-gcm", "--activate")
    cli_key = next(json.loads(path.read_text())["id"] for path in (live / "keys").glob("*.json") if json.loads(path.read_text())["name"] == "cli-raw-key")
    with server(api, live, env) as port:
        cli_blob = encrypt(cli_key, 1, b"CLI raw invoice", b"cli", writer)
        decrypt(cli_blob, b"cli", b"CLI raw invoice", survivor)
        recovery_records.append(dict(blob=cli_blob, aad_hex=b"cli".hex(), plaintext_hex=b"CLI raw invoice".hex()))
    offline(live, "backup", "create", str(archive))
    offline(live, "backup", "verify", str(archive))
    offline(live, "key", "migrate-parent", "--from", kek, "--to", destination)
    with server(api, live, env) as port:
        for record in recovery_records:
            decrypt(record["blob"], bytes.fromhex(record["aad_hex"]), bytes.fromhex(record["plaintext_hex"]), survivor)
        check("all raw versions retain exact AES material after native parent migration", all(version["wrapping_key_id"] == destination for kid in raw_keys.values() for version in json.loads((live / "keys" / (kid+".json")).read_text())["versions"]))
        call("DELETE", "/api/auth/keys/" + original_reader["key_id"])
        deny(recovery_records[0]["blob"], b"", reader, 401)
        call("POST", f"/api/keys/{terminal}/revoke", body=dict(reason="raw recovery rehearsal"))
        deny(terminal_blob, b"terminal", survivor)
    offline(restored, "backup", "restore", str(archive))
    with server(api, restored, env) as port:
        for record in recovery_records:
            decrypt(record["blob"], bytes.fromhex(record["aad_hex"]), bytes.fromhex(record["plaintext_hex"]), survivor)
        deny(recovery_records[0]["blob"], b"", reader, 401)
        deny(terminal_blob, b"terminal", survivor)
    budget_live, budget_restored = root / "budget-live", root / "budget-restored"
    budget_env = dict(env, CITADEL_RAW_GCM_DEFAULT_MAX_ENCRYPTIONS="3")
    with server(api, budget_live, budget_env) as port:
        budget_domain = key("Domain", key("Root"))
        budget_key = key("raw-aes256-gcm", key("KeyEncrypting", budget_domain))
        budget_records = []
        for plain in (b"budget 1", b"budget 2"):
            budget_records.append(dict(blob=encrypt(budget_key, 1, plain, b""), aad_hex="", plaintext_hex=plain.hex()))
    budget_archive = root / "raw-budget.ctdlbak"
    offline(budget_live, "backup", "create", str(budget_archive))
    with server(api, budget_live, budget_env) as port:
        def attempt(_):
            return request(port, "POST", base(budget_key) + "/raw-encrypt", admin, dict(key_version=1, plaintext_hex=b"budget 3".hex(), aad_hex=""))
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(attempt, range(12)))
        winners = [blob for code,blob in outcomes if code == 200]
        check("concurrent retained budget admits exactly one remaining invocation", len(winners) == 1 and all(code in (200,400) for code,_ in outcomes))
        budget_records.append(dict(blob=winners[0], aad_hex="", plaintext_hex=b"budget 3".hex()))
    offline(budget_restored, "backup", "restore", str(budget_archive))
    check("budget restore actually rolls back local metadata count", json.loads((budget_restored / "keys" / (budget_key + ".json")).read_text())["usage_count"] == 2)
    with server(api, budget_restored, dict(budget_env, CITADEL_RAW_GCM_DEFAULT_MAX_ENCRYPTIONS="100")) as port:
        for record in budget_records:
            decrypt(record["blob"], b"", bytes.fromhex(record["plaintext_hex"]))
        call("POST", base(budget_key) + "/raw-encrypt", body=dict(key_version=1, plaintext_hex="00", aad_hex=""), expected=400)
    retained_budget = json.loads((checkpoint / "checkpoint.sha256").read_text())["managed_aes_usage"][budget_key]
    check("independent budget remains used=3 limit=3 after raised-default stale restore", retained_budget == dict(used=3,limit=3))
    if recovery_package is not None:
        recovery_package.mkdir(parents=True)
        for name, source in [("raw.ctdlbak", archive), ("raw-budget.ctdlbak", budget_archive), ("credentials.json", authority / "credentials.json")]:
            shutil.copyfile(source, recovery_package / name)
        shutil.copytree(journal, recovery_package / "journal")
        shutil.copytree(checkpoint, recovery_package / "checkpoint")
        manifest = dict(master=master.hex(), admin=admin, survivor=survivor, withdrawn=reader,
                        records=recovery_records, terminal_blob=terminal_blob, budget_key=budget_key, budget_records=budget_records)
        (recovery_package / "fixture.json").write_text(json.dumps(manifest))
        inventory = {str(path.relative_to(recovery_package)):hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(recovery_package.rglob("*")) if path.is_file()}
        (recovery_package / "inventory.json").write_text(json.dumps(inventory,indent=2))
        for path in recovery_package.rglob("*"):
            if path.is_file(): path.chmod(0o600)
    return dict(result="PASS", checks=checks, samples=samples, commands=commands, independent_provider=subprocess.check_output([reference,"--version"],text=True).strip(),
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(), reference_sha256=hashlib.sha256(Path(reference).read_bytes()).hexdigest(),
                fixture_helper_sha256=hashlib.sha256(Path(fixture_helper).read_bytes()).hexdigest(), archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                retained_budget=retained_budget, scope="Local native file profile, two raw AES sizes, retained authority outside encrypted backups")


def restore_vm(api, cli, package):
    assert not Path("/source").exists(), "source disk must be detached"
    inventory = json.loads((package / "inventory.json").read_text())
    for name, expected in inventory.items():
        assert hashlib.sha256((package / name).read_bytes()).hexdigest() == expected
    fixture = json.loads((package / "fixture.json").read_text())
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    master, admin = bytes.fromhex(fixture["master"]), fixture["admin"]
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_REVOCATION_DIR=str(package / "journal"), CITADEL_CHECKPOINT_DIR=str(package / "checkpoint"),
               CITADEL_API_KEYS_PATH=str(package / "credentials.json"), CITADEL_RAW_GCM_DEFAULT_MAX_ENCRYPTIONS="100",
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    checks = []
    with tempfile.TemporaryDirectory(prefix="citadel-raw-clean-") as temporary:
        retained = Path(temporary) / "retained"
        retained.mkdir()
        shutil.copytree(package / "journal", retained / "journal")
        shutil.copytree(package / "checkpoint", retained / "checkpoint")
        shutil.copyfile(package / "credentials.json", retained / "credentials.json")
        env.update(CITADEL_REVOCATION_DIR=str(retained / "journal"), CITADEL_CHECKPOINT_DIR=str(retained / "checkpoint"), CITADEL_API_KEYS_PATH=str(retained / "credentials.json"))
        for name, records in [("raw", fixture["records"]), ("raw-budget", fixture["budget_records"])]:
            data = Path(temporary) / name
            subprocess.run([cli,"backup","restore",str(package / (name+".ctdlbak"))],env=dict(env,CITADEL_DATA_DIR=str(data)),check=True,capture_output=True)
            with server(api, data, env) as port:
                for record in records:
                    code, body = request(port,"POST",f"/api/v2/kms/keys/{record['blob']['key_id']}/raw-decrypt",fixture["survivor"] if name=="raw" else admin,dict(blob=record["blob"],aad_hex=record["aad_hex"]))
                    assert code==200 and body==dict(plaintext_hex=record["plaintext_hex"])
                    checks.append("exact raw recovery "+name)
                if name=="raw":
                    probe = records[0]
                    code, body = request(port,"POST",f"/api/v2/kms/keys/{probe['blob']['key_id']}/raw-decrypt",fixture["withdrawn"],dict(blob=probe["blob"],aad_hex=probe["aad_hex"]))
                    assert code==401 and "plaintext_hex" not in body
                    checks.append("withdrawn credential remains denied")
                    terminal = fixture["terminal_blob"]
                    code, body = request(port,"POST",f"/api/v2/kms/keys/{terminal['key_id']}/raw-decrypt",admin,dict(blob=terminal,aad_hex=b"terminal".hex()))
                    assert code==400 and "plaintext_hex" not in body
                    checks.append("revoked raw key remains denied")
                else:
                    code, body = request(port,"POST",f"/api/v2/kms/keys/{fixture['budget_key']}/raw-encrypt",admin,dict(key_version=1,plaintext_hex="00",aad_hex=""))
                    assert code==400 and "ciphertext_hex" not in body
                    checks.append("stale budget and raised default cannot add invocation")
    return dict(result="PASS", checks=checks, source_disk_absent=True, api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("api")
    parser.add_argument("cli")
    parser.add_argument("fixture_helper")
    parser.add_argument("reference")
    parser.add_argument("output",type=Path)
    parser.add_argument("--recovery-package",type=Path)
    parser.add_argument("--restore-package",type=Path)
    args = parser.parse_args()
    if args.restore_package:
        result = restore_vm(args.api,args.cli,args.restore_package)
    else:
        with tempfile.TemporaryDirectory(prefix="citadel-raw-gcm-") as temporary:
            result = exercise(args.api,args.cli,args.fixture_helper,args.reference,Path(temporary),args.recovery_package)
    args.output.write_text(json.dumps(result,indent=2)+"\n")