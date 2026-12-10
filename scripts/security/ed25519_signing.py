"""Exercise pure Ed25519 through the live API, lifecycle and an encrypted restore."""
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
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
        response = urlopen(req, timeout=10)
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
    """OpenSSL's EVP API also accepts the empty input rejected by pkeyutl."""
    library = ctypes.util.find_library("crypto") or "libcrypto.so.3"
    crypto = ctypes.CDLL(library)
    pointer, size = ctypes.c_void_p, ctypes.c_size_t
    crypto.EVP_PKEY_new_raw_public_key_ex.argtypes = [pointer, ctypes.c_char_p, ctypes.c_char_p, pointer, size]
    crypto.EVP_PKEY_new_raw_public_key_ex.restype = pointer
    crypto.EVP_MD_CTX_new.restype = pointer
    crypto.EVP_DigestVerifyInit.argtypes = [pointer, pointer, pointer, pointer, pointer]
    crypto.EVP_DigestVerify.argtypes = [pointer, pointer, size, pointer, size]
    crypto.EVP_MD_CTX_free.argtypes = [pointer]
    crypto.EVP_PKEY_free.argtypes = [pointer]
    crypto.OpenSSL_version.argtypes = [ctypes.c_int]
    crypto.OpenSSL_version.restype = ctypes.c_char_p

    def verify(public, signature, message):
        pub, sig, msg = (ctypes.create_string_buffer(value) for value in (public, signature, message))
        key = crypto.EVP_PKEY_new_raw_public_key_ex(None, b"ED25519", None, pub, len(public))
        ctx = crypto.EVP_MD_CTX_new()
        if not key or not ctx:
            raise RuntimeError("OpenSSL verifier allocation failed")
        try:
            if crypto.EVP_DigestVerifyInit(ctx, None, None, None, key) != 1:
                raise RuntimeError("OpenSSL Ed25519 verifier initialization failed")
            return crypto.EVP_DigestVerify(ctx, sig, len(signature), msg, len(message)) == 1
        finally:
            crypto.EVP_MD_CTX_free(ctx)
            crypto.EVP_PKEY_free(key)

    return verify, crypto.OpenSSL_version(0).decode("ascii")


def exercise(api, cli, root):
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
            "RFC-8032-raw", "SubjectPublicKeyInfo-DER", "SubjectPublicKeyInfo-PEM")
        raw_bytes, der_bytes, pem_bytes = bytes.fromhex(raw["public_key_hex"]), bytes.fromhex(der["public_key_hex"]), pem["public_key_pem"].encode()
        for sample, payload, length in ((raw, raw_bytes, 32), (der, der_bytes, 44), (pem, pem_bytes, 113)):
            assert sample["algorithm"] == "ec-sign-ed25519" and sample["purpose"] == "asymmetric-sign"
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
        assert len(signature) == 64
        raw, pem = pub
        assert verify(raw, signature, message)
        assert not verify(raw, signature, message + b"x")
        assert not verify(raw, signature, hashlib.sha512(message).digest())
        assert not verify(raw, signature[:-1] + bytes([signature[-1] ^ 1]), message)
        verifications += 4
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
        kid = key("ec-sign-ed25519", kek)
        base = f"/api/v2/kms/keys/{kid}"
        endpoint = base + "/sign-message"
        body = {"message_hex": message.hex()}
        catalog = call("GET", "/api/v2/kms/algorithms", credential=reader)
        entry = next(item for item in catalog["algorithms"] if item["id"] == "ec-sign-ed25519")
        assert entry["max_message_bytes"] == 65536 and entry["signature_bytes"] == 64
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
    return dict(result="PASS", checks=len(checks), http=checks, openssl_verification_checks=verifications,
                public_samples=public_samples, signature_samples=signature_samples,
                archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),
                cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(),
                openssl_cli=subprocess.check_output(["openssl", "version"], text=True).strip(),
                openssl_evp=library_version,
                scope="Pure Ed25519 software leaf, one Linux host, exact original messages, retained credentials/journal/checkpoint")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    with tempfile.TemporaryDirectory() as directory:
        result = exercise(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()), Path(directory))
    Path(sys.argv[3]).write_text(json.dumps(result, indent=2) + "\n")
