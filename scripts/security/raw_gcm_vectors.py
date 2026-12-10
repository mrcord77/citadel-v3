"""Compare the independent OpenSSL EVP driver against pinned raw GCM vectors."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def exercise(reference):
    fixture = Path(__file__).resolve().parents[2] / "citadel-keystore/tests/fixtures/raw-gcm-cavp.json"
    entries = json.loads(fixture.read_text())
    observations = []
    with tempfile.TemporaryDirectory(prefix="citadel-raw-vectors-") as temporary:
        root = Path(temporary)
        for index, entry in enumerate(entries):
            case = entry["case"]
            folder = root / str(index)
            folder.mkdir()
            message, aad, encrypted, recovered = [folder / name for name in ("message", "aad", "encrypted", "recovered")]
            message.write_bytes(bytes.fromhex(case["PT"]))
            aad.write_bytes(bytes.fromhex(case["AAD"]))
            result = subprocess.run([str(reference), "encrypt", case["Key"], case["IV"], str(message), str(aad), str(encrypted)], capture_output=True, text=True, check=True)
            assert encrypted.read_bytes().hex() == case["CT"]
            assert result.stdout.strip() == case["Tag"]
            subprocess.run([str(reference), "decrypt", case["Key"], case["IV"], str(encrypted), str(aad), str(recovered), case["Tag"]], capture_output=True, check=True)
            assert recovered.read_bytes() == message.read_bytes()
            for changed in ("IV", "Tag", "AAD"):
                altered = dict(case)
                value = bytes.fromhex(altered[changed])
                altered[changed] = (bytes([value[0] ^ 1]) + value[1:]).hex() if value else "00"
                aad.write_bytes(bytes.fromhex(altered["AAD"]))
                rejected = folder / ("rejected-" + changed)
                attempt = subprocess.run([str(reference), "decrypt", altered["Key"], altered["IV"], str(encrypted), str(aad), str(rejected), altered["Tag"]], capture_output=True)
                assert attempt.returncode != 0 and not rejected.exists()
            observations.append(dict(key_bits=entry["key_bits"], exact_ciphertext=True, exact_tag=True, exact_plaintext=True, authentication_negatives=3, source=entry["source"], source_sha256=entry["source_sha256"]))
    return dict(result="PASS", cases=observations, fixture_sha256=hashlib.sha256(fixture.read_bytes()).hexdigest(), reference_sha256=hashlib.sha256(reference.read_bytes()).hexdigest(), provider=subprocess.check_output([str(reference),"--version"],text=True).strip())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference",type=Path)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    args.output.write_text(json.dumps(exercise(args.reference.resolve()),indent=2)+"\n")