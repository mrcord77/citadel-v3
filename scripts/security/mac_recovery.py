"""Functional HMAC purpose rehearsal using disposable native HTTP keys."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

from replica_revocation import request, server


def exercise(api, root, algorithm):
    tag_bytes = {"hmac-sha224": 28, "hmac-sha256": 32, "hmac-sha384": 48, "hmac-sha512": 64}[algorithm]
    master, admin = secrets.token_bytes(32), secrets.token_hex(24)
    env = {k: v for k, v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
               CITADEL_ENABLE_VERSION_DESTRUCTION="1",
               CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    checks = []
    samples = {}

    def call(method, path, token=admin, data=None, status=200):
        code, body = request(port, method, path, token, data)
        if code != status:
            raise RuntimeError(f"{method} {path}: {code}, expected {status}: {body}")
        checks.append(f"{method} {path}: {code}")
        return body

    def key(kind, parent=None):
        data = {"name": "mac-rehearsal", "key_type": kind}
        if kind == "Mac":
            data["algorithm"] = algorithm
        if parent:
            data["parent_id"] = parent
        kid = call("POST", "/api/keys", data=data, status=201)["key_id"]
        call("POST", f"/api/keys/{kid}/activate", data={})
        return kid

    def identity(scope, domain):
        return call("POST", "/api/auth/keys", data={"name": "mac-role", "scopes": [scope],
                    "allowed_domains": [domain]}, status=201)["api_key"]

    def sign(message, token=None):
        body = call("POST", base + "/mac-sign", signer if token is None else token,
                    {"payload_hex": message.hex()})
        assert set(body) == {"key_id", "key_version", "algorithm", "mac_hex"}
        assert body["key_id"] == kid and body["algorithm"] == algorithm
        assert len(bytes.fromhex(body["mac_hex"])) == tag_bytes
        return body

    def verify(message, signed, valid=True):
        body = call("POST", base + "/mac-verify", verifier,
                    {"payload_hex": message.hex(), "key_version": signed["key_version"], "mac_hex": signed["mac_hex"]})
        assert body == {"key_id": kid, "key_version": signed["key_version"],
                        "algorithm": algorithm, "valid": valid}
        return body

    directory = root / "store"
    message = b"invoice 28; amount 783.41; recipient 9872"
    with server(api, directory, env) as port:
        domain = key("Domain", key("Root"))
        other = key("Domain", key("Root"))
        kek = key("KeyEncrypting", domain)
        call("POST", "/api/keys", data={"name": "wrong-purpose", "key_type": "DataEncrypting",
             "parent_id": kek, "algorithm": algorithm}, status=400)
        kid = key("Mac", kek)
        dek = key("DataEncrypting", kek)
        signing = key("Signing", kek)
        base = f"/api/v2/kms/keys/{kid}"
        signer, verifier = identity("mac-sign", domain), identity("mac-verify", domain)
        one = sign(message)
        samples["tag"] = one
        assert sign(message) == one
        samples["verification"] = verify(message, one)
        verify(message + b"0", one, False)
        bad = dict(one, mac_hex="00" * tag_bytes)
        verify(message, bad, False)
        verify(message, dict(one, mac_hex="00" * (48 if tag_bytes == 32 else 32)), False)
        assert sign(b"")["mac_hex"] != one["mac_hex"]
        for role in ("read", "sign", "data-encrypt", "encrypt", "mac-verify"):
            call("POST", base + "/mac-sign", identity(role, domain), {"payload_hex": message.hex()}, 403)
        call("POST", base + "/mac-verify", signer,
             {"payload_hex": message.hex(), "key_version": 1, "mac_hex": one["mac_hex"]}, 403)
        cross = call("POST", base + "/mac-sign", identity("mac-sign", other), {"payload_hex": message.hex()}, 404)
        missing = call("POST", "/api/v2/kms/keys/" + "0" * 32 + "/mac-sign", signer,
                       {"payload_hex": message.hex()}, 404)
        assert cross == missing == {"error": "MAC key unavailable"}
        for wrong in (dek, signing):
            assert call("POST", f"/api/v2/kms/keys/{wrong}/mac-sign", signer,
                        {"payload_hex": message.hex()}, 404) == missing
        call("GET", base + "/versions/1/public-key", identity("read", domain), status=404)
        call("POST", f"/api/keys/{kid}/sign", data={"payload_hex": message.hex()}, status=400)
        call("POST", f"/api/keys/{kid}/encrypt", data={"plaintext": "invoice", "aad": "billing", "context": "test"}, status=400)
        for invalid in ({"payload_hex": "z"}, {"payload_hex": message.hex(), "algorithm": "sha1"}):
            call("POST", base + "/mac-sign", signer, invalid, 400)
        for tag, version in (("00", 1), (one["mac_hex"], 0)):
            call("POST", base + "/mac-verify", verifier,
                 {"payload_hex": message.hex(), "key_version": version, "mac_hex": tag}, 400)
        largest = bytes(range(256)) * 2048
        boundary_tag = sign(largest)
        verify(largest, boundary_tag)
        verify(largest[:-1] + b"\x00", boundary_tag, False)
        call("POST", base + "/mac-sign", signer, {"payload_hex": (largest + b"\x00").hex()}, 413)
        with ThreadPoolExecutor(max_workers=8) as pool:
            assert all(value == one for value in pool.map(sign, [message] * 20))
        call("POST", base + "/rotate", data={"expected_revision": 0})
        two = sign(message)
        assert two["key_version"] == 2 and two["mac_hex"] != one["mac_hex"]
        call("POST", base + "/versions/1/destruction", data={"action": "schedule", "operation_id": "mac-unsupported",
             "expected_revision": 1, "destroy_at": (datetime.now(timezone.utc) + timedelta(days=2)).isoformat(),
             "retention_clearance_id": "mac-retention"}, status=409)
        verify(message, one)
        verify(message, two)
        verify(message, dict(one, key_version=2), False)
        assert call("GET", base + "/versions/2")["inventory"] == {"purpose": "mac", "algorithm": algorithm}
        metadata = json.loads((directory / "keys" / f"{kid}.json").read_text())
        assert all(v["public_key_hex"] == "" and v["secret_key_hex"].startswith("ckw:") and v["mac_algorithm"] == algorithm
                   and v["wrapping_key_id"] == kek for v in metadata["versions"])
        checks.append("Every generated MAC version has empty public bytes and KEK-wrapped secret material")
        parent = directory / "keys" / f"{kek}.json"
        offline = root / "unavailable-parent"
        parent.rename(offline)
        try:
            call("POST", base + "/mac-sign", admin, {"payload_hex": message.hex()}, 503)
        finally:
            offline.rename(parent)
        assert sign(message) == two
    with server(api, directory, env) as port:
        assert sign(message) == two
        verify(message, one)
        verify(message, two)
        call("POST", base + "/versions/1/state", data={"disabled": True, "expected_revision": 1})
        call("POST", base + "/mac-verify", verifier,
             {"payload_hex": message.hex(), "key_version": 1, "mac_hex": one["mac_hex"]}, 404)
        verify(message, two)
        call("POST", base + "/versions/1/state", data={"disabled": False, "expected_revision": 2})
        verify(message, one)
        call("POST", f"/api/keys/{kid}/revoke", data={"reason": "MAC lifecycle rehearsal"})
        call("POST", base + "/mac-sign", signer, {"payload_hex": message.hex()}, 404)
        call("POST", base + "/mac-verify", verifier,
             {"payload_hex": message.hex(), "key_version": 1, "mac_hex": one["mac_hex"]}, 404)
    return {"result": "PASS", "algorithm": algorithm, "checks": checks, "samples": samples,
            "scope": "One Linux software keystore. Native KAT test covers RFC 4231 vectors separately.",
            "api_sha256": hashlib.sha256(Path(api).read_bytes()).hexdigest()}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="citadel-mac-") as directory:
        results = [exercise(str(Path(sys.argv[1]).resolve()), Path(directory) / algorithm, algorithm)
                   for algorithm in ("hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512")]
    receipt = {"result": "PASS", "algorithms": results,
               "checks": [result["algorithm"] + " " + check for result in results for check in result["checks"]]}
    text = json.dumps(receipt, indent=2)
    print(text)
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(text + "\n")
