"""Exercise pure Ed25519 through the live API, lifecycle and an encrypted restore."""
import ctypes
import ctypes.util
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
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from replica_revocation import server


def request(port, method, path, key, body):
    req = Request(f"http://127.0.0.1:{port}{path}", method=method,
                  headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                  data=None if body is None else json.dumps(body).encode())
    try:
        response = urlopen(req, timeout=60)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            result = json.loads(raw or b"null")
        except json.JSONDecodeError:
            result = raw.decode("utf8")
        return response.status, result


def evp_verifier():
    """Independent Cloudflare CIRCL Go implementation, never used in production."""
    binary = os.environ["CITADEL_SLH_GO_REFERENCE"]
    def verify(public, signature, message, context=b""):
        request = dict(public_key_hex=public.hex(), signature_hex=signature.hex(), message_hex=message.hex(), context_hex=context.hex())
        result = subprocess.run([binary], input=json.dumps(request), text=True, capture_output=True, check=True)
        return json.loads(result.stdout)["valid"]
    return verify, "Cloudflare CIRCL v1.6.5"


def exercise(api, cli, root, export=None):
    verify, library_version = evp_verifier()
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_RPS="500", CITADEL_RATE_LIMIT_BURST="500")
    data = root / "data"
    for label, variable in (("journal", "CITADEL_REVOCATION_DIR"), ("checkpoint", "CITADEL_CHECKPOINT_DIR")):
        path = root / label
        path.mkdir()
        env[variable] = str(path)

    def offline(directory, *args):
        subprocess.run([cli, *args], env=dict(env, CITADEL_DATA_DIR=str(directory)), capture_output=True, check=True)

    offline(data, "backup", "init-revocations")
    with server(api, data, env):
        pass
    credentials = root / "retained-credentials.json"
    (data / "api-keys.json").rename(credentials)
    env["CITADEL_API_KEYS_PATH"] = str(credentials)
    checks, public_samples, signature_samples = [], [], []
    verifications = 0

    def call(method, path, body=None, credential=admin, expected=(200,)):
        code, result = request(port, method, path, credential, body)
        if code not in expected:
            raise RuntimeError(f"{method} {path}: expected {expected}, got {code}: {result}")
        if code >= 400 and isinstance(result, dict):
            assert "signature_hex" not in result and "public_key_hex" not in result
        checks.append([method, path, code])
        return result

    def key(kind, parent=None):
        body = {"name": "billing", "key_type": kind}
        if parent:
            body["parent_id"] = parent
        kid = call("POST", "/api/keys", body, expected=(201,))["key_id"]
        call("POST", f"/api/keys/{kid}/activate", {})
        return kid

    def credential(scope, domain):
        return call("POST", "/api/auth/keys", {"name": scope, "scopes": [scope],
                    "allowed_domains": [domain]}, expected=(201,))

    def public(kid, version):
        base = f"/api/v2/kms/keys/{kid}/versions/{version}/public-key"
        raw = call("GET", base, credential=reader)
        der = call("GET", base + "?format=spki-der", credential=reader)
        pem = call("GET", base + "?format=spki-pem", credential=reader)
        assert raw == call("GET", base + "?format=raw", credential=reader)
        assert (raw["format"], der["format"], pem["format"]) == (
            "FIPS-205-raw", "SubjectPublicKeyInfo-DER", "SubjectPublicKeyInfo-PEM")
        raw_bytes, der_bytes, pem_bytes = bytes.fromhex(raw["public_key_hex"]), bytes.fromhex(der["public_key_hex"]), pem["public_key_pem"].encode()
        for sample, payload, length in ((raw, raw_bytes, 32), (der, der_bytes, 50), (pem, pem_bytes, 122)):
            assert sample["algorithm"] == "slh-dsa-sha2-128s" and sample["purpose"] == "asymmetric-sign"
            assert len(payload) == sample["public_key_bytes"] == length
            assert hashlib.sha256(payload).hexdigest() == sample["sha256"]
            public_samples.append(sample)
        (root / "public.pem").write_bytes(pem_bytes)
        parsed = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(root / "public.pem"), "-outform", "DER"])
        assert parsed == der_bytes and der_bytes[-32:] == raw_bytes
        return raw_bytes, pem_bytes

    def validate(pub, signed, message):
        nonlocal verifications
        signature = bytes.fromhex(signed["signature_hex"])
        assert len(signature) == 7856
        raw, pem = pub
        assert verify(raw, signature, message)
        assert not verify(raw, signature, message + b"x")
        assert not verify(raw, signature, hashlib.sha512(message).digest())
        assert not verify(raw, signature[:-1] + bytes([signature[-1] ^ 1]), message)
        assert not verify(raw, signature, message, b"\x01")
        assert not verify(raw, signature[:-1], message)
        verifications += 6
        if message:
            (root / "public.pem").write_bytes(pem)
            (root / "signature").write_bytes(signature)
            (root / "invoice").write_bytes(message)
            result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(root / "public.pem"),
                                     "-rawin", "-sigfile", str(root / "signature"), "-in", str(root / "invoice")], capture_output=True)
            assert result.returncode == 0, result.stderr
            verifications += 1
        signature_samples.append(signed)

    message = b"invoice 306\0USD\xff"
    with server(api, data, env) as port:
        domain = key("Domain", key("Root"))
        kek = key("KeyEncrypting", domain)
        signer_info = credential("sign", domain)
        signer = signer_info["api_key"]
        reader = credential("read", domain)["api_key"]
        outsider = credential("sign", key("Domain", key("Root")))["api_key"]
        kid = key("slh-dsa-sha2-128s", kek)
        base = f"/api/v2/kms/keys/{kid}"
        endpoint = base + "/sign-message"
        body = {"message_hex": message.hex()}
        catalog = call("GET", "/api/v2/kms/algorithms", credential=reader)
        entry = next(item for item in catalog["algorithms"] if item["id"] == "slh-dsa-sha2-128s")
        assert entry["max_message_bytes"] == 65536 and entry["signature_bytes"] == 7856
        versions = []
        for version in (1, 2):
            if version == 2:
                call("POST", f"/api/keys/{kid}/rotate", {})
            pub = public(kid, version)
            signed = call("POST", endpoint, body, signer)
            assert signed["key_version"] == version and signed["key_id"] == kid
            validate(pub, signed, message)
            empty = call("POST", endpoint, {"message_hex": ""}, signer)
            validate(pub, empty, b"")
            versions.append((pub, signed))
        assert versions[0][0][0] != versions[1][0][0]
        assert not verify(versions[0][0][0], bytes.fromhex(versions[1][1]["signature_hex"]), message)
        large = bytes(range(256)) * 256
        validate(versions[-1][0], call("POST", endpoint, {"message_hex": large.hex()}, signer), large)
        call("POST", endpoint, {"message_hex": (large + b"x").hex()}, signer, (413,))
        call("POST", endpoint, {"message_hex": "abc"}, signer, (400,))
        call("POST", endpoint, {"message_hex": "zz"}, signer, (400,))
        call("POST", endpoint, {"message_hex": "", "digest_hex": "00"*32}, signer, (422,))
        call("POST", endpoint, {"message_hex": "", "context_hex": "01"}, signer, (422,))
        call("POST", endpoint, {"message_hex": "", "prehash": True}, signer, (422,))
        call("POST", endpoint, body, reader, (403,))
        call("POST", endpoint, body, outsider, (403,404))
        call("POST", endpoint, body, "invalid", (401,))
        call("GET", base + "/versions/2/public-key", credential=signer, expected=(403,))
        call("POST", base + "/sign-digest", {"digest_hex": "00"*32}, signer, (400,))
        call("POST", f"/api/keys/{kid}/sign", {"payload_hex": message.hex()}, signer, (400,))
        for kind in ("ec-sign-p256-sha256", "Signing", "DataEncrypting"):
            other = key(kind, kek)
            call("POST", f"/api/v2/kms/keys/{other}/sign-message", body, signer, (400,))
        state_path = base + "/versions/2/state"
        call("POST", state_path, {"disabled": True, "expected_revision": 1})
        call("POST", endpoint, body, signer, (400,))
        call("GET", base + "/versions/2/public-key", credential=reader, expected=(404,))
        call("POST", state_path, {"disabled": False, "expected_revision": 2})
        validate(versions[-1][0], call("POST", endpoint, body, signer), message)

    with server(api, data, env) as port:
        validate(versions[-1][0], call("POST", endpoint, body, signer), message)
    with server(api, data, env) as port:
        canary = key("slh-dsa-sha2-128s", kek)
        canary_public = public(canary, 1)
        validate(canary_public, call("POST", f"/api/v2/kms/keys/{canary}/sign-message", body, signer), message)
    archive = root / "backup.ctdlbak"
    offline(data, "backup", "create", str(archive))
    offline(data, "backup", "verify", str(archive))
    restored = root / "restored"
    offline(restored, "backup", "restore", str(archive))
    with server(api, restored, env) as port:
        for version, (pub, signed) in enumerate(versions, 1):
            assert public(kid, version) == pub
            validate(pub, signed, message)
        recovered = call("POST", endpoint, body, signer)
        assert recovered["key_version"] == 2
        validate(versions[-1][0], recovered, message)
        call("DELETE", "/api/auth/keys/" + signer_info["key_id"])
        call("POST", endpoint, body, signer, (401,))
        call("POST", f"/api/keys/{kid}/revoke", {"reason": "test complete"})
        call("POST", endpoint, body, admin, (400,403))
    stale = root / "stale"
    offline(stale, "backup", "restore", str(archive))
    with server(api, stale, env) as port:
        call("POST", endpoint, body, signer, (401,))
        call("POST", endpoint, body, admin, (400,403))
        call("GET", base + "/versions/1/public-key", credential=reader, expected=(404,))
    if export is not None:
        export.mkdir(parents=True)
        shutil.copy2(archive, export / "backup.ctdlbak")
        shutil.copy2(credentials, export / "credentials.json")
        shutil.copytree(root / "journal", export / "journal")
        shutil.copytree(root / "checkpoint", export / "checkpoint")
        (export / "custody.json").write_text(json.dumps(dict(master=master.hex(), admin=admin)))
        (export / "cases.json").write_text(json.dumps(dict(canary=canary, revoked_key=kid,
            public_raw_hex=canary_public[0].hex(), message_hex=message.hex(), revoked_credential=signer)))
    return dict(result="PASS", checks=len(checks), http=checks, independent_verification_checks=verifications, circl_verification_checks=6*len(signature_samples), openssl_verification_checks=verifications-6*len(signature_samples),
                public_samples=public_samples, signature_samples=signature_samples,
                archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),
                cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(),
                openssl_cli=subprocess.check_output(["openssl", "version"], text=True).strip(),
                independent_verifier=library_version,
                scope="Pure SLH-DSA-SHA2-128s software leaf, one Linux host, exact original messages, retained credentials/journal/checkpoint")


def restore_package(api, cli, root, package):
    assert not Path("/source/state").exists(), "fresh guest must not mount source state"
    retained = root / "retained"
    shutil.copytree(package, retained)
    custody = json.loads((retained / "custody.json").read_text())
    cases = json.loads((retained / "cases.json").read_text())
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=custody["master"],
        CITADEL_API_KEY_HASH=hmac.new(bytes.fromhex(custody["master"]),custody["admin"].encode(),hashlib.sha256).hexdigest(),
        CITADEL_REVOCATION_DIR=str(retained/"journal"), CITADEL_CHECKPOINT_DIR=str(retained/"checkpoint"),
        CITADEL_API_KEYS_PATH=str(retained/"credentials.json"), CITADEL_RATE_LIMIT_RPS="500",CITADEL_RATE_LIMIT_BURST="500")
    data=root/"restored"
    result=subprocess.run([cli,"backup","restore",str(retained/"backup.ctdlbak")],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True)
    assert result.returncode==0,result.stderr
    verify,_=evp_verifier(); checks=[]
    with server(api,data,env) as port:
        path=f'/api/v2/kms/keys/{cases["canary"]}/sign-message'; body={"message_hex":cases["message_hex"]}
        code,signed=request(port,"POST",path,custody["admin"],body)
        assert code==200,(code,signed)
        assert verify(bytes.fromhex(cases["public_raw_hex"]),bytes.fromhex(signed["signature_hex"]),bytes.fromhex(cases["message_hex"]))
        checks.append(dict(result="restored-active-key-signature-independent-verification",http_status=code))
        code,result=request(port,"POST",path,cases["revoked_credential"],body)
        assert code==401 and (not isinstance(result, dict) or "signature_hex" not in result),(code,result)
        checks.append(dict(result="revoked-credential-denied",http_status=code))
        code,result=request(port,"POST",f'/api/v2/kms/keys/{cases["revoked_key"]}/sign-message',custody["admin"],body)
        assert code in (400,403) and (not isinstance(result, dict) or "signature_hex" not in result),(code,result)
        checks.append(dict(result="revoked-key-denied",http_status=code))
    return dict(result="PASS",source_disk_absent=True,checks=checks,api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())

if __name__ == "__main__":
    if not __debug__: raise RuntimeError("requires assertions")
    with tempfile.TemporaryDirectory() as directory:
        if len(sys.argv)>4 and sys.argv[4]=="--restore-package":
            result=restore_package(str(Path(sys.argv[1]).resolve()),str(Path(sys.argv[2]).resolve()),Path(directory),Path(sys.argv[5]))
        else:
            result=exercise(str(Path(sys.argv[1]).resolve()),str(Path(sys.argv[2]).resolve()),Path(directory),Path(sys.argv[5]) if len(sys.argv)>4 and sys.argv[4]=="--recovery-package" else None)
    Path(sys.argv[3]).write_text(json.dumps(result,indent=2)+"\n")
