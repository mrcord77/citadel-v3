"""Verify pinned published ECDSA signatures using OpenSSL, without a Citadel executable."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def integer(value):
    raw = int(value, 16).to_bytes(33, "big").lstrip(b"\0") or b"\0"
    if raw[0] & 128:
        raw = b"\0" + raw
    return bytes((2, len(raw))) + raw


def run():
    path = Path(__file__).resolve().parents[2] / "citadel-signer/tests/fixtures/secp256k1-bitcoinjs.json"
    fixtures = json.loads(path.read_text())
    cases = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for case in fixtures["cases"]:
            private = bytes.fromhex(case["d"].zfill(64))
            # RFC 5915 ECPrivateKey, named curve secp256k1, public component derived by OpenSSL.
            body = b"\x02\x01\x01\x04\x20" + private + b"\xa0\x07\x06\x05\x2b\x81\x04\x00\x0a"
            (root / "private.der").write_bytes(bytes((0x30,len(body)))+body)
            subprocess.run(["openssl","pkey","-inform","DER","-in",str(root/"private.der"),"-pubout","-out",str(root/"public.pem")],check=True,capture_output=True)
            body = integer(case["signature"]["r"]) + integer(case["signature"]["s"])
            (root/"signature.der").write_bytes(bytes((0x30,len(body)))+body)
            message = case["message"].encode()
            assert hashlib.sha256(message).hexdigest() == case["sha256"]
            for candidate,expected in ((message,True),(message+b"x",False),(hashlib.sha256(message).digest(),False)):
                (root/"message").write_bytes(candidate)
                result = subprocess.run(["openssl","dgst","-sha256","-verify",str(root/"public.pem"),"-signature",str(root/"signature.der"),str(root/"message")],capture_output=True)
                assert (result.returncode == 0) == expected
            cases.append(dict(message_sha256=case["sha256"], published_signature=True, changed_message_denied=True, double_hash_denied=True))
    return dict(result="PASS", cases=cases, source=fixtures["source"], fixture_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),openssl=subprocess.check_output(["openssl","version"],text=True).strip())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    Path(sys.argv[1]).write_text(json.dumps(run(),indent=2)+"\n")
