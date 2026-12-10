#!/usr/bin/env python3
"""Independent OpenSSL sender for Citadel's explicitly selected RSA seed import.

The authenticated descriptor file is canonical provider output, ending in one
LF. Its exact bytes, excluding that LF, are the OAEP context input. No private
seed is passed through command-line arguments. This is not a Google packet.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


def read(path, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or (private and info.st_mode & 0o077):
            raise ValueError("expected regular owner-private seed file")
        data = source.read(limit + 1)
        if len(data) > limit:
            raise ValueError("input exceeds bound")
        return data


def wrap(job_path, seed_path, output, fingerprint):
    raw = read(job_path, 32768)
    if hashlib.sha256(raw).hexdigest() != fingerprint:
        raise ValueError("descriptor differs from independently approved fingerprint")
    if not raw.endswith(b"\n") or raw.endswith(b"\n\n"):
        raise ValueError("expected canonical provider descriptor with one trailing LF")
    job = json.loads(raw)
    if (job["format"] != "citadel-import-job-v1"
            or job["suite"] != "RSA-OAEP-3072-SHA256-Citadel-context-v1"
            or job.get("custody") is not None):
        raise ValueError("unsupported descriptor or protection profile")
    size = {"xwing": 32, "ml-kem-768": 64, "ml-kem-1024": 64}.get(job["algorithm"])
    seed = read(seed_path, 64, True)
    if size is None or len(seed) != size:
        raise ValueError("unsupported seed target or length")
    label = hashlib.sha256(b"Citadel customer seed import v1\x00" + raw[:-1]).hexdigest()
    with tempfile.TemporaryDirectory(prefix="citadel-oaep-") as temporary:
        directory = Path(temporary)
        for name, data in (("public.der", base64.b64decode(job["public_key"], validate=True)),
                           ("seed", seed)):
            with (directory / name).open("xb") as target:
                os.chmod(target.fileno(), 0o600)
                target.write(data)
        subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-keyform", "DER",
                        "-inkey", str(directory / "public.der"), "-in", str(directory / "seed"),
                        "-out", str(directory / "ciphertext"), "-pkeyopt", "rsa_padding_mode:oaep",
                        "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256",
                        "-pkeyopt", "rsa_oaep_label:" + label], check=True)
        ciphertext = (directory / "ciphertext").read_bytes()
    if len(ciphertext) != 384:
        raise ValueError("expected RSA3072 ciphertext")
    packet = dict(format="citadel-wrapped-seed-v1", job_id=job["job_id"],
                  wrapped=base64.b64encode(ciphertext).decode("ascii"))
    # A retry cannot overwrite an earlier approved packet.
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(json.dumps(packet, separators=(",", ":")).encode() + b"\n")
        target.flush()
        os.fsync(target.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("job", type=Path)
    parser.add_argument("raw_seed", type=Path)
    parser.add_argument("envelope", type=Path)
    parser.add_argument("approved_job_sha256")
    args = parser.parse_args()
    wrap(args.job, args.raw_seed, args.envelope, args.approved_job_sha256)


if __name__ == "__main__":
    main()