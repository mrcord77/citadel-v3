"""Check RFC 4231 expected values with Python/OpenSSL independently of Rust."""
import hashlib
import hmac
import json
from pathlib import Path
import ssl
import sys


def check():
    fixture = Path(__file__).resolve().parents[2] / "citadel-keystore/tests/fixtures/hmac-rfc4231.json"
    document = json.loads(fixture.read_text())
    results = []
    for case in document["cases"]:
        key, message = bytes.fromhex(case["key_hex"]), bytes.fromhex(case["message_hex"])
        for algorithm, expected in case["expected"].items():
            digest = getattr(hashlib, algorithm.removeprefix("hmac-"))
            original = hmac.new(key, message, digest).hexdigest()
            zero_extended = hmac.new(key.ljust(digest().digest_size, b"\x00"), message, digest).hexdigest()
            if original != expected or zero_extended != expected:
                raise RuntimeError(f"RFC 4231 case {case['case']} {algorithm} mismatch")
            results.append({"case": case["case"], "algorithm": algorithm, "expected": expected,
                            "original": original, "zero_extended": zero_extended})
    return {"result": "PASS", "source": document["source"], "checks": results,
            "fixture_sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(),
            "python": sys.version, "openssl": ssl.OPENSSL_VERSION}


if __name__ == "__main__":
    text = json.dumps(check(), indent=2)
    print(text)
    if len(sys.argv) > 1:
        Path(sys.argv[1]).write_text(text + "\n")
