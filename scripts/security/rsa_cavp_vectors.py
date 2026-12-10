"""Verify public CAVP signatures and the native signer output with OpenSSL."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def check(executable, raw_output):
    raw = subprocess.check_output([executable])
    Path(raw_output).write_bytes(raw)
    vectors = json.loads(raw)
    assert len(vectors) == 20
    outcomes = []
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for index, case in enumerate(vectors):
            public = root / "public.der"
            signature = root / "signature.bin"
            message = root / "message.bin"
            public.write_bytes(bytes.fromhex(case["public_der_hex"]))
            content = bytes.fromhex(case["message_hex"])
            is_pss = "-pss-" in case["algorithm"]
            options = ["-sigopt", "rsa_padding_mode:" + ("pss" if is_pss else "pkcs1")]
            if is_pss:
                options += ["-sigopt", "rsa_pss_saltlen:32", "-sigopt", "rsa_mgf1_md:sha256"]
            command = ["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", str(public), "-signature", str(signature)]
            if not is_pss:
                assert case["signature_hex"] == case["expected_signature_hex"]
            valid, denied = 0, 0
            for name in ("expected_signature_hex", "signature_hex"):
                signature.write_bytes(bytes.fromhex(case[name]))
                for value, expected in ((content, True), (content + b"changed", False), (hashlib.sha256(content).digest(), False)):
                    message.write_bytes(value)
                    result = subprocess.run(command + options + [str(message)], capture_output=True)
                    assert (result.returncode == 0) == expected, (index, name, expected, result.stderr)
                    valid += int(expected)
                    denied += int(not expected)
                message.write_bytes(content)
                other = ["-sigopt", "rsa_padding_mode:" + ("pkcs1" if is_pss else "pss")]
                assert subprocess.run(command + other + [str(message)], capture_output=True).returncode != 0
                denied += 1
                if is_pss:
                    bad_salt = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:31", "-sigopt", "rsa_mgf1_md:sha256"]
                    assert subprocess.run(command + bad_salt + [str(message)], capture_output=True).returncode != 0
                    denied += 1
                corrupt = bytearray(signature.read_bytes())
                corrupt[0] ^= 1
                signature.write_bytes(corrupt)
                assert subprocess.run(command + options + [str(message)], capture_output=True).returncode != 0
                denied += 1
            outcomes.append(dict(index=index, algorithm=case["algorithm"], valid_signatures=valid, invalid_checks=denied))
    return dict(result="PASS", vectors=outcomes, native_output_sha256=hashlib.sha256(raw).hexdigest(), openssl=subprocess.check_output(["openssl", "version"], text=True).strip())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    Path(sys.argv[2]).write_text(json.dumps(check(sys.argv[1], sys.argv[3]), indent=2) + "\n")
