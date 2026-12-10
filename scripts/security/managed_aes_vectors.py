"""Independently verify the retained AES-GCM CAVP and binding vectors."""
import hashlib
import json
from pathlib import Path
import sys

import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def check():
    fixture = Path(__file__).resolve().parents[2] / "citadel-keystore/tests/fixtures/managed-aes256gcm.json"
    data = json.loads(fixture.read_text())
    results = []
    for case in data["cases"]:
        encrypted = AESGCM(bytes.fromhex(case["Key"])).encrypt(bytes.fromhex(case["IV"]),
            bytes.fromhex(case["PT"]), bytes.fromhex(case["AAD"]))
        if encrypted.hex() != case["CT"] + case["Tag"]:
            raise RuntimeError("CAVP encryption differs from expected bytes")
        recovered = AESGCM(bytes.fromhex(case["Key"])).decrypt(bytes.fromhex(case["IV"]), encrypted, bytes.fromhex(case["AAD"]))
        if recovered.hex() != case["PT"]:
            raise RuntimeError("CAVP decryption differs from expected bytes")
        results.append({"parameters": case["parameters"], "count": case["Count"], "result": "PASS"})
    case = data["binding_case"]
    aad = bytes.fromhex(case["aad_hex"])
    bound = b"\xffcitadel-managed-aes256gcm-v1"
    for value in (case["key_id"].encode(), case["domain_id"].encode()):
        bound += len(value).to_bytes(8, "big") + value
    bound += case["version"].to_bytes(4, "big") + len(aad).to_bytes(8, "big") + aad
    if bound.hex() != case["bound_aad_hex"]:
        raise RuntimeError("Managed AES identity binding differs from expected bytes")
    actual = AESGCM(bytes.fromhex(case["key_hex"])).encrypt(bytes.fromhex(case["nonce_hex"]),
        bytes.fromhex(case["plaintext_hex"]), bound)
    if actual.hex() != case["ciphertext_hex"]:
        raise RuntimeError("Managed AES binding encryption differs from expected bytes")
    return {"result": "PASS", "cavp_cases": results, "binding_case": "PASS", "source": data["mirror_url"],
            "source_sha256": data["source_sha256"], "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(),
            "python": sys.version, "cryptography": cryptography.__version__}


if __name__ == "__main__":
    text = json.dumps(check(), indent=2)
    print(text)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(text + "\n")
