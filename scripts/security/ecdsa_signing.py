"""Verify Citadel's ECDSA digest signatures with an independent OpenSSL process."""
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


def exercise(api, cli, root):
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
    checks, cases, samples = [], [], []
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
        (root / "sig.der").write_bytes(bytes.fromhex(signed["signature_hex"]))
        for content, valid in ((message, True), (message + b"x", False),
                               (hashlib.new(digest_name, message).digest(), False)):
            (root / "invoice").write_bytes(content)
            cmd = ["openssl", "dgst", "-" + digest_name, "-verify", str(root / "key.pem"),
                   "-signature", str(root / "sig.der"), str(root / "invoice")]
            assert (subprocess.run(cmd, capture_output=True).returncode == 0) == valid

    with server(api, data, env) as port:
        domain = key("Domain", key("Root"))
        kek = key("KeyEncrypting", domain)
        signer, reader = credential("sign", domain), credential("read", domain)
        outsider = credential("sign", key("Domain", key("Root")))
        for algorithm, digest_name in (("ec-sign-p256-sha256","sha256"), ("ec-sign-p384-sha384","sha384")):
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
                pub = call("GET", base + f"/versions/{version}/public-key?format=spki-pem", credential=reader)
                assert pub["algorithm"] == algorithm
                validate(pub, signed, digest_name)
                der = call("GET", base + f"/versions/{version}/public-key?format=spki-der", credential=reader)
                assert der == call("GET", base + f"/versions/{version}/public-key", credential=reader)
                assert hashlib.sha256(bytes.fromhex(der["public_key_hex"])).hexdigest() == der["sha256"]
                samples.extend([pub, der])
                signatures.append((pub, signed))
            assert signatures[0][0]["sha256"] != signatures[1][0]["sha256"]
            call("POST", endpoint, digest, reader, (403,))
            call("POST", endpoint, digest, outsider, (403,404))
            call("POST", endpoint, {"digest_hex": "00"* (48 if digest_name=="sha256" else 32)}, signer, (400,))
            call("GET", base + "/versions/1/public-key?format=raw", credential=reader, expected=(400,))
            call("POST", f"/api/keys/{kid}/sign", {"payload_hex": message.hex()}, signer, (400,))
            cases.append((kid, digest_name, digest, signatures))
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
            call("POST", f"/api/keys/{kid}/revoke", {"reason": "test complete"})
            call("POST", base + "/sign-digest", digest, signer, (400,403))
    return dict(result="PASS", http=checks, public_samples=samples, archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), openssl=subprocess.check_output(["openssl","version"],text=True).strip(),
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    with tempfile.TemporaryDirectory() as root:
        result = exercise(sys.argv[1], sys.argv[2], Path(root))
    Path(sys.argv[3]).write_text(json.dumps(result,indent=2) + "\n")
