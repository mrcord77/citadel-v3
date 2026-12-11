"""Verify Citadel's RSA digest signatures with an independent OpenSSL process."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

from replica_revocation import request, server


def padding(algorithm):
    options = ["-sigopt", "rsa_padding_mode:" + ("pss" if "-pss-" in algorithm else "pkcs1")]
    if "-pss-" in algorithm:
        options += ["-sigopt", "rsa_pss_saltlen:32", "-sigopt", "rsa_mgf1_md:sha256"]
    return options


def exercise(api, cli, root, export=None):
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_RPS="500", CITADEL_RATE_LIMIT_BURST="500")
    data = root / "data"
    for label, var in (("journal", "CITADEL_REVOCATION_DIR"), ("checkpoint", "CITADEL_CHECKPOINT_DIR")):
        path = root / label
        path.mkdir()
        env[var] = str(path)
    def offline(directory, *args):
        subprocess.run([cli, *args], env=dict(env, CITADEL_DATA_DIR=str(directory)), capture_output=True, check=True)
    offline(data, "backup", "init-revocations")
    with server(api, data, env):
        pass
    credentials = root / "retained-credentials.json"
    (data / "api-keys.json").rename(credentials)
    env["CITADEL_API_KEYS_PATH"] = str(credentials)
    message = b"invoice 306\0USD\xff"
    checks, cases, samples, signature_samples, canaries, revoked_credentials = [], [], [], [], [], []
    def call(method, path, body=None, credential=admin, expected=(200,)):
        code, result = request(port, method, path, credential, body)
        if code not in expected:
            raise RuntimeError(f"{method} {path}: expected {expected}, got {code}: {result}")
        if code >= 400 and isinstance(result, dict):
            assert "signature_hex" not in result and "public_key_pem" not in result
        checks.append([method, path, code])
        return result

    def key(kind, parent=None):
        args = {"name": "billing", "key_type": kind}
        if parent:
            args["parent_id"] = parent
        kid = call("POST", "/api/keys", args, expected=(201,))["key_id"]
        call("POST", f"/api/keys/{kid}/activate", {})
        return kid

    def credential(scope, domain):
        return call("POST", "/api/auth/keys", {"name": scope, "scopes": [scope],
                    "allowed_domains": [domain]}, expected=(201,))["api_key"]

    def validate(public, signed, digest_name):
        pem = public["public_key_pem"].encode("ascii")
        assert len(pem) == public["public_key_bytes"]
        assert hashlib.sha256(pem).hexdigest() == public["sha256"]
        (root / "key.pem").write_bytes(pem)
        signature = bytes.fromhex(signed["signature_hex"])
        assert len(signature) == 384
        (root / "sig.der").write_bytes(signature)
        for content, valid in ((message, True), (message + b"x", False),
                               (hashlib.new(digest_name, message).digest(), False)):
            (root / "invoice").write_bytes(content)
            cmd = ["openssl", "dgst", "-" + digest_name, "-verify", str(root / "key.pem"),
                   "-signature", str(root / "sig.der"), *padding(public["algorithm"]), str(root / "invoice")]
            assert (subprocess.run(cmd, capture_output=True).returncode == 0) == valid
        (root / "invoice").write_bytes(message)
        base = ["openssl", "dgst", "-sha256", "-verify", str(root / "key.pem"), "-signature", str(root / "sig.der")]
        wrong = "rsa-sign-pkcs1-3072-sha256" if "-pss-" in public["algorithm"] else "rsa-sign-pss-3072-sha256"
        assert subprocess.run(base + padding(wrong) + [str(root / "invoice")], capture_output=True).returncode != 0
        if "-pss-" in public["algorithm"]:
            for wrong_options in (["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:0"],
                                  ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32", "-sigopt", "rsa_mgf1_md:sha384"]):
                assert subprocess.run(base + wrong_options + [str(root / "invoice")], capture_output=True).returncode != 0

    with server(api, data, env) as port:
        domain = key("Domain", key("Root"))
        kek = key("KeyEncrypting", domain)
        signer, reader = credential("sign", domain), credential("read", domain)
        outsider = credential("sign", key("Domain", key("Root")))
        for algorithm, digest_name in (("rsa-sign-pss-3072-sha256","sha256"), ("rsa-sign-pkcs1-3072-sha256","sha256")):
            kid = key(algorithm, kek)
            base = f"/api/v2/kms/keys/{kid}"
            endpoint = base + "/sign-digest"
            digest = {"digest_hex": hashlib.new(digest_name, message).hexdigest()}
            signatures = []
            for version in (1, 2):
                if version == 2:
                    call("POST", f"/api/keys/{kid}/rotate", {})
                signed = call("POST", endpoint, digest, signer)
                assert signed["key_version"] == version and signed["key_id"] == kid
                repeated = call("POST", endpoint, digest, signer)
                assert repeated["key_version"] == version
                assert (signed["signature_hex"] == repeated["signature_hex"]) == ("-pkcs1-" in algorithm)
                pub = call("GET", base + f"/versions/{version}/public-key?format=spki-pem", credential=reader)
                assert pub["algorithm"] == algorithm
                validate(pub, signed, digest_name)
                der = call("GET", base + f"/versions/{version}/public-key?format=spki-der", credential=reader)
                assert der == call("GET", base + f"/versions/{version}/public-key", credential=reader)
                assert hashlib.sha256(bytes.fromhex(der["public_key_hex"])).hexdigest() == der["sha256"]
                samples.extend([pub, der])
                signatures.append((pub, signed))
                signature_samples.append(signed)
            assert signatures[0][0]["sha256"] != signatures[1][0]["sha256"]
            call("POST", endpoint, digest, reader, (403,))
            call("POST", endpoint, digest, outsider, (403,404))
            call("POST", endpoint, {"digest_hex": "00"* (48 if digest_name=="sha256" else 32)}, signer, (400,))
            call("GET", base + "/versions/1/public-key?format=raw", credential=reader, expected=(400,))
            call("POST", f"/api/keys/{kid}/sign", {"payload_hex": message.hex()}, signer, (400,))
            state_path = base + "/versions/2/state"
            call("POST", state_path, {"disabled": True, "expected_revision": 1})
            call("POST", endpoint, digest, signer, (400,))
            call("GET", base + "/versions/2/public-key", credential=reader, expected=(404,))
            call("POST", state_path, {"disabled": False, "expected_revision": 2})
            validate(signatures[-1][0], call("POST", endpoint, digest, signer), digest_name)
            call("POST", endpoint, digest, "invalid", (401,))
            call("GET", base + "/versions/2/public-key", credential=signer, expected=(403,))
            call("POST", endpoint, {"digest_hex":"zz"*32}, signer, (400,))
            call("POST", endpoint, {"digest_hex":"abc"}, signer, (400,))
            call("POST", base + "/sign-message", {"message_hex":message.hex()}, signer, (400,))
            call("POST", base + "/asymmetric-decrypt", {"key_version":2, "ciphertext_hex":"00"*384}, admin, (400,))
            current = call("GET", base + "/primary")
            selected = call("POST", base + "/primary", {"version":1, "expected_revision":current["primary_revision"]})
            old_primary = call("POST", endpoint, digest, signer)
            assert old_primary["key_version"] == 1
            validate(signatures[0][0], old_primary, digest_name)
            call("POST", base + "/primary", {"version":2, "expected_revision":selected["primary_revision"]})

            cases.append((kid, digest_name, digest, signatures))
        if export is not None:
            for algorithm, name in (("rsa-sign-pss-3072-sha256", "sha256"), ("rsa-sign-pkcs1-3072-sha256", "sha256")):
                kid = key(algorithm, kek)
                base = f"/api/v2/kms/keys/{kid}"
                pub = call("GET", base + "/versions/1/public-key?format=spki-pem", credential=reader)
                canaries.append(dict(key_id=kid, public=pub, digest_name=name,
                                     digest_hex=hashlib.new(name, message).hexdigest()))
    for alias in ("RsaPss3072Sha256", "rsa-sign-pkcs1-3072-sha256"):
        offline(data, "key", "generate", "--name", "cli-rsa-sign", "--key-type", alias, "--parent", kek, "--activate")
    archive = root / "backup.ctdlbak"
    offline(data, "backup", "create", str(archive))
    offline(data, "backup", "verify", str(archive))
    restored = root / "restored"
    offline(restored, "backup", "restore", str(archive))
    with server(api, restored, env) as port:
        for kid, name, digest, signatures in cases:
            base = f"/api/v2/kms/keys/{kid}"
            for version, (pub, signed) in enumerate(signatures, 1):
                old = call("GET", base + f"/versions/{version}/public-key?format=spki-pem", credential=reader)
                assert old == pub
                validate(old, signed, name)
            recovered = call("POST", base + "/sign-digest", digest, signer)
            assert recovered["key_version"] == 2
            validate(signatures[-1][0], recovered, name)
            temporary = call("POST", "/api/auth/keys", {"name":"credential-revocation", "scopes":["sign"], "allowed_domains":[domain]}, expected=(201,))
            validate(signatures[-1][0], call("POST", base+"/sign-digest", digest, temporary["api_key"]), name)
            call("DELETE", "/api/auth/keys/"+temporary["key_id"])
            call("POST", base+"/sign-digest", digest, temporary["api_key"], (401,))
            revoked_credentials.append(temporary["api_key"])
            call("POST", f"/api/keys/{kid}/revoke", {"reason": "test complete"})
            call("POST", base + "/sign-digest", digest, signer, (400,403))
    if export is not None:
        export.mkdir(parents=True)
        shutil.copy2(archive, export / "backup.ctdlbak")
        shutil.copy2(credentials, export / "credentials.json")
        shutil.copytree(root / "journal", export / "journal")
        shutil.copytree(root / "checkpoint", export / "checkpoint")
        (export / "custody.json").write_text(json.dumps(dict(master=master.hex(), admin=admin)))
        (export / "cases.json").write_text(json.dumps(dict(canaries=canaries,
             revoked=[dict(key_id=kid, digest=digest) for kid, _, digest, _ in cases],
             message_hex=message.hex(), revoked_credentials=revoked_credentials)))
    return dict(result="PASS", http=checks, public_samples=samples, signature_samples=signature_samples, credential_revocation_checks=len(revoked_credentials), cli_generated_profiles=["RsaPss3072Sha256","rsa-sign-pkcs1-3072-sha256"], archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), openssl=subprocess.check_output(["openssl","version"],text=True).strip(),
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())


def restore_package(api, cli, root, package):
    assert not Path("/source/state").exists(), "fresh guest must not mount source state"
    # The retained transport disk is mounted read-only in the fresh guest.
    # Operational authorities need private writable copies for their locks and updates.
    retained = root / "retained"
    shutil.copytree(package, retained)
    package = retained
    custody = json.loads((package / "custody.json").read_text())
    cases = json.loads((package / "cases.json").read_text())
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file",
       CITADEL_MASTER_KEY=custody["master"], CITADEL_API_KEY_HASH=hmac.new(bytes.fromhex(custody["master"]), custody["admin"].encode(),hashlib.sha256).hexdigest(),
       CITADEL_REVOCATION_DIR=str(package / "journal"), CITADEL_CHECKPOINT_DIR=str(package / "checkpoint"),
       CITADEL_API_KEYS_PATH=str(package / "credentials.json"), CITADEL_RATE_LIMIT_RPS="500", CITADEL_RATE_LIMIT_BURST="500")
    data = root / "restored"
    restored = subprocess.run([cli,"backup","restore",str(package / "backup.ctdlbak")],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True)
    if restored.returncode:
        raise RuntimeError("restore failed: " + restored.stderr.decode(errors="replace"))
    checked = []
    with server(api,data,env) as port:
        for case in cases["canaries"]:
            code,signed = request(port,"POST",f'/api/v2/kms/keys/{case["key_id"]}/sign-digest',custody["admin"],{"digest_hex":case["digest_hex"]})
            assert code == 200 and signed["key_version"] == 1
            (root / "public.pem").write_text(case["public"]["public_key_pem"])
            (root / "signature.der").write_bytes(bytes.fromhex(signed["signature_hex"]))
            (root / "invoice").write_bytes(bytes.fromhex(cases["message_hex"]))
            subprocess.run(["openssl","dgst","-"+case["digest_name"],"-verify",str(root/"public.pem"),"-signature",str(root/"signature.der"),*padding(case["public"]["algorithm"]),str(root/"invoice")],check=True,capture_output=True)
            checked.append(dict(algorithm=case["public"]["algorithm"], result="restored-signature-verified"))
        for case in cases["revoked"]:
            code,result = request(port,"POST",f'/api/v2/kms/keys/{case["key_id"]}/sign-digest',custody["admin"],case["digest"])
            assert code in (400,403), (code, result)
            assert not isinstance(result, dict) or "signature_hex" not in result
            checked.append(dict(key_id=case["key_id"], result="revocation-denied", http_status=code))
        active = cases["canaries"][-1]
        for token in cases["revoked_credentials"]:
            code,result = request(port,"POST",f'/api/v2/kms/keys/{active["key_id"]}/sign-digest',token,{"digest_hex":active["digest_hex"]})
            assert code == 401, (code, result)
            assert not isinstance(result, dict) or "signature_hex" not in result
            checked.append(dict(result="revoked-credential-denied", http_status=code))
    return dict(result="PASS", source_disk_absent=True, checks=checked,
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    with tempfile.TemporaryDirectory() as root:
        if len(sys.argv)>4 and sys.argv[4] == "--restore-package":
            result = restore_package(sys.argv[1], sys.argv[2], Path(root), Path(sys.argv[5]))
        else:
            result = exercise(sys.argv[1], sys.argv[2], Path(root), Path(sys.argv[5]) if len(sys.argv)>4 and sys.argv[4] == "--recovery-package" else None)
    Path(sys.argv[3]).write_text(json.dumps(result,indent=2) + "\n")
