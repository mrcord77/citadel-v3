#!/usr/bin/env python3
"""Verify an actual candidate, execute its tools, and exercise rejection controls."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args()
    candidate = args.candidate.resolve()
    results = args.results.resolve()
    results.mkdir(parents=True, exist_ok=False)
    verifier = Path(__file__).with_name("candidate.py")
    outcomes = []

    def check(name, command, success):
        result = subprocess.run(command, capture_output=True, text=True)
        (results / f"{name}.stdout.txt").write_text(result.stdout)
        (results / f"{name}.stderr.txt").write_text(result.stderr)
        passed = (result.returncode == 0) == success
        outcomes.append({"name": name, "exit_code": result.returncode,
                         "expected_success": success, "passed": passed})
        (results / "results.json").write_text(json.dumps(outcomes, indent=2) + "\n")
        if not passed:
            raise RuntimeError(f"Unexpected result for {name}")

    def verification(path, public_key=args.public_key, revision=args.source_commit):
        return ["python3", str(verifier), "verify", "--candidate", str(path),
                "--public-key", str(public_key), "--source-commit", revision]

    check("valid-candidate", verification(candidate), True)
    check("cli-executes", [str(candidate / "bin/citadel"), "--help"], True)
    check("rekey-helper-executes", [str(candidate / "bin/citadel-rekey-artifact"), "--help"], True)
    check("wrong-revision", verification(candidate, revision="0" * 40), False)
    with tempfile.TemporaryDirectory(prefix="citadel-release-controls-", dir=results) as temporary:
        root = Path(temporary)
        wrong_private = root / "wrong.pem"
        wrong_public = root / "wrong.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(wrong_private)], check=True)
        subprocess.run(["openssl", "pkey", "-in", str(wrong_private), "-pubout", "-out", str(wrong_public)], check=True)
        check("wrong-signing-key", verification(candidate, public_key=wrong_public), False)
        policy = root / "operator-revocations.json"
        enforced = verification(candidate) + ["--signer-policy", str(policy)]
        check("missing-policy", enforced, False)
        def publish(revoked, expires="2099-01-01T00:00:00Z"):
            policy.write_text(json.dumps(dict(schema="citadel-release-revocations-v1",
                                              expires_utc=expires, revoked_spki_sha256=revoked)))
        def fingerprint(pubkey):
            der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(pubkey),
                                           "-pubout", "-outform", "DER"])
            return hashlib.sha256(der).hexdigest()
        publish([fingerprint(wrong_public)])
        check("other-signer-revoked", enforced, True)
        publish([fingerprint(args.public_key)])
        check("candidate-signer-revoked", enforced, False)
        publish([], expires="2020-01-01T00:00:00Z")
        check("expired-policy", enforced, False)
        publish(["invalid"])
        check("malformed-policy", enforced, False)
        modified = root / "modified"
        shutil.copytree(candidate, modified)
        binary = modified / "bin/citadel"
        original = binary.read_bytes()
        with binary.open("ab") as stream:
            stream.write(b"tampered")
        check("altered-binary", verification(modified), False)
        binary.write_bytes(original)
        extra = modified / "unexpected-file"
        extra.write_text("extra")
        check("additional-file", verification(modified), False)
        extra.unlink()
        provenance = modified / "provenance.json"
        original = provenance.read_bytes()
        provenance.write_text("{}")
        check("altered-provenance", verification(modified), False)
        provenance.write_bytes(original)
        manifest = modified / "manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b" ")
        check("altered-manifest", verification(modified), False)
    (results / "results.json").write_text(json.dumps(outcomes, indent=2) + "\n")
    print(json.dumps({"passed": len(outcomes), "results": str(results)}))


if __name__ == "__main__":
    main()
