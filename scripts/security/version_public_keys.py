"""Exercise historical ML-DSA public export and a separate local verifier."""
import base64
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


def exercise(api, verifier, root, circl=None, algorithm="ml-dsa-65"):
    assert algorithm in ("ml-dsa-65", "ml-dsa-87")
    raw_bytes = 1952 if algorithm == "ml-dsa-65" else 2592
    der_bytes = 1974 if algorithm == "ml-dsa-65" else 2614
    kind = "Signing" if algorithm == "ml-dsa-65" else "MlDsa87"
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    checks = []
    evidence = {}
    catalog = None
    openssl_mldsa = algorithm.upper().encode() in subprocess.check_output(["openssl", "list", "-signature-algorithms"])

    def call(method, path, token=admin, data=None, status=200):
        code, body = request(port, method, path, token, data)
        if code != status:
            raise RuntimeError(f"{method} {path}: {code}, expected {status}: {body}")
        checks.append(f"{method} {path}: {code}")
        return body

    def key(kind, parent=None):
        data = {"name": "public-contract", "key_type": kind}
        if parent:
            data["parent_id"] = parent
        kid = call("POST", "/api/keys", data=data, status=201)["key_id"]
        call("POST", f"/api/keys/{kid}/activate", data={})
        return kid

    def identity(scope, domain):
        return call("POST", "/api/auth/keys", data={"name": "public-reader", "scopes": [scope],
                    "allowed_domains": [domain]}, status=201)["api_key"]

    def verify(public, payload, signed, valid=True):
        fixture = {"algorithm":algorithm,"public_key_hex": public["public_key_hex"], "payload_hex": payload.hex(),
                   "signature_hex": signed["signature_hex"], "expected_valid": valid}
        exported = call("GET", f"{base}/{public['version']}/public-key?format=spki-der", reader)
        der = bytes.fromhex(exported["public_key_hex"])
        assert exported["format"] == "SubjectPublicKeyInfo-DER" and len(der) == exported["public_key_bytes"] == der_bytes
        assert exported["sha256"] == hashlib.sha256(der).hexdigest() and exported["encoding"] == "hex"
        assert der.endswith(bytes.fromhex(public["public_key_hex"])) and exported["version"] == public["version"]
        evidence["spki_version_" + str(public["version"])] = exported
        armored = call("GET", f"{base}/{public['version']}/public-key?format=spki-pem", reader)
        pem = armored["public_key_pem"].encode("ascii")
        lines = pem.splitlines()
        assert lines[0] == b"-----BEGIN PUBLIC KEY-----" and lines[-1] == b"-----END PUBLIC KEY-----"
        assert base64.b64decode(b"".join(lines[1:-1]), validate=True) == der
        assert len(pem) == armored["public_key_bytes"] and hashlib.sha256(pem).hexdigest() == armored["sha256"]
        assert armored["format"] == "SubjectPublicKeyInfo-PEM" and armored["encoding"] == "pem"
        evidence["pem_version_" + str(public["version"])] = armored
        if openssl_mldsa:
            (root / "key.der").write_bytes(der)
            (root / "key.pem").write_bytes(pem)
            (root / "message.bin").write_bytes(payload)
            (root / "signature.bin").write_bytes(bytes.fromhex(signed["signature_hex"]))
            for serialization in ("DER", "PEM"):
                result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", serialization,
                                         "-inkey", str(root / ("key." + serialization.lower())), "-rawin",
                                         "-in", str(root/"message.bin"), "-sigfile", str(root/"signature.bin")],
                                        capture_output=True)
                assert result.returncode == (0 if valid else 1), (result.returncode, result.stderr)
                checks.append(f"OpenSSL {serialization} public key and signature expected valid={valid}")
        target = root / "verify.json"
        target.write_text(json.dumps(fixture))
        subprocess.run([verifier, str(target)], check=True)
        checks.append(f"Rust verifier expected valid={valid}")
        if circl:
            subprocess.run([circl, str(target)], check=True)
            checks.append(f"Independent Go CIRCL verifier expected valid={valid}")

    def public(version):
        result = call("GET", f"{base}/{version}/public-key", reader)
        assert set(result) == {"key_id", "version", "purpose", "algorithm", "format", "encoding",
                               "public_key_hex", "public_key_bytes", "sha256"}
        assert (result["key_id"], result["version"], result["purpose"], result["algorithm"],
                result["format"], result["encoding"], result["public_key_bytes"]) == (
                    kid, version, "asymmetric-sign", algorithm, "FIPS-204-raw", "hex", raw_bytes)
        assert hashlib.sha256(bytes.fromhex(result["public_key_hex"])).hexdigest() == result["sha256"]
        checks.append(f"Public format and independent SHA-256 version {version}")
        return result

    directory = root / "store"
    with server(api, directory, env) as port:
        catalog = call("GET", "/api/v2/kms/algorithms")
        assert catalog["scope"] == "native-keystore"
        assert {a["id"] for a in catalog["algorithms"]} >= {
            "citadel-x25519-mlkem768", "citadel-p384-mlkem1024", "ml-dsa-65",
            "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512", "aes256-gcm", "ec-sign-p256-sha256", "ec-sign-p384-sha384", "ec-sign-ed25519", "rsa-decrypt-oaep-3072-sha256"}
        call("GET", "/api/v2/kms/algorithms", "invalid", status=401)
        domain = key("Domain", key("Root"))
        other = key("Domain", key("Root"))
        parent = key("KeyEncrypting", domain)
        assert algorithm in {a["id"] for a in catalog["algorithms"]}
        kid = key(kind, parent)
        dek = key("DataEncrypting", parent)
        base = f"/api/v2/kms/keys/{kid}/versions"
        reader = identity("read", domain)
        assert call("GET", "/api/v2/kms/algorithms", reader) == catalog
        call("GET", "/api/v2/kms/algorithms", identity("record-read", domain), status=403)
        payload = b"invoice ID 8839: pay exactly 731.19"
        signed = call("POST", f"/api/keys/{kid}/sign", data={"payload_hex": payload.hex()})
        original = public(1)
        assert call("GET", base + "/1/public-key?format=raw", reader) == original
        assert call("GET", f"/api/keys/{kid}/verifying-key", reader)["verifying_key_hex"] == original["public_key_hex"]
        evidence["version_1"] = original
        verify(original, payload, signed)
        verify(original, payload + b"0", signed, False)
        denied = call("GET", base + "/1/public-key", identity("read", other), status=404)
        assert denied == call("GET", base + "/99/public-key", reader, status=404)
        assert denied == call("GET", base + "/1/public-key?format=spki-der", identity("read", other), status=404)
        call("GET", f"/api/v2/kms/keys/{dek}/versions/1/public-key", reader, status=404)
        call("GET", base + "/1/public-key", identity("record-read", domain), status=403)
        call("POST", f"/api/keys/{kid}/rotate", data={})
        newer = public(2)
        evidence["version_2"] = newer
        assert call("GET", f"/api/keys/{kid}/verifying-key", reader)["verifying_key_hex"] == newer["public_key_hex"]
        assert newer["public_key_hex"] != original["public_key_hex"]
        assert public(1) == original
        verify(public(1), payload, signed)
        verify(newer, payload, signed, False)
    with server(api, directory, env) as port:
        assert public(1) == original
        assert public(2) == newer
        verify(public(1), payload, signed)
        revision = call("GET", f"/api/v2/kms/keys/{kid}/primary")["primary_revision"]
        changed = call("POST", base + "/1/state", data={"disabled": True, "expected_revision": revision})
        call("GET", base + "/1/public-key", reader, status=404)
        call("POST", base + "/1/state", data={"disabled": False, "expected_revision": changed["primary_revision"]})
        assert public(1) == original
        call("POST", f"/api/keys/{kid}/revoke", data={"reason": "public export rehearsal"})
        call("GET", base + "/1/public-key", reader, status=404)
        call("GET", base + "/2/public-key", reader, status=404)
        call("GET", base + "/2/public-key?format=spki-der", reader, status=404)
    return {"result": "PASS", "checks": checks, "public_samples": evidence, "algorithm_catalog": catalog,
            "openssl_spki_signature_verification": "PASS" if openssl_mldsa else "SKIP: OpenSSL lacks " + algorithm,
            "verification_scope": ("Rust and independent Go CIRCL pure ML-DSA verification" if circl else
                                   "Separate executable using the same pinned Rust primitive"),
            "circl_verifier_sha256": hashlib.sha256(Path(circl).read_bytes()).hexdigest() if circl else None,
            "api_sha256": hashlib.sha256(Path(api).read_bytes()).hexdigest(),
            "verifier_sha256": hashlib.sha256(Path(verifier).read_bytes()).hexdigest()}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="citadel-public-key-") as directory:
        receipt = exercise(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()), Path(directory),
                           str(Path(sys.argv[4]).resolve()) if len(sys.argv) > 4 else None,
                           sys.argv[5] if len(sys.argv)>5 else "ml-dsa-65")
    text = json.dumps(receipt, indent=2)
    print(text)
    if len(sys.argv) > 3:
        Path(sys.argv[3]).write_text(text + "\n")
