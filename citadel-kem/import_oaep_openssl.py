#!/usr/bin/env python3
"""Independent OpenSSL sender for Citadel's explicitly selected RSA seed import.

The authenticated descriptor file is canonical provider output, ending in one
LF. Its exact bytes, excluding that LF, are the OAEP context input. No private
seed is passed through command-line arguments. The AES-KWP reference uses OpenSSL EVP directly and does not put the ephemeral
AES wrapping key on a command line. This is not a Google packet.
"""
import argparse
import ctypes
import ctypes.util
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


def openssl_kwp(key, data, encrypt):
    """Independent OpenSSL EVP RFC5649 primitive, no secret command arguments."""
    if len(key) != 32:
        raise ValueError("AES256 key required")
    crypto = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
    ptr, integer = ctypes.c_void_p, ctypes.c_int
    crypto.EVP_CIPHER_fetch.argtypes = [ptr, ctypes.c_char_p, ctypes.c_char_p]
    crypto.EVP_CIPHER_fetch.restype = ptr
    crypto.EVP_CIPHER_free.argtypes = [ptr]
    crypto.EVP_CIPHER_CTX_new.restype = ptr
    crypto.EVP_CIPHER_CTX_free.argtypes = [ptr]
    crypto.EVP_CIPHER_CTX_set_flags.argtypes = [ptr, integer]
    crypto.EVP_CipherInit_ex.argtypes = [ptr, ptr, ptr, ptr, ptr, integer]
    crypto.EVP_CipherUpdate.argtypes = [ptr, ptr, ctypes.POINTER(integer), ptr, integer]
    crypto.EVP_CipherFinal_ex.argtypes = [ptr, ptr, ctypes.POINTER(integer)]
    cipher = crypto.EVP_CIPHER_fetch(None, b"AES-256-WRAP-PAD", None)
    ctx = crypto.EVP_CIPHER_CTX_new()
    if not cipher or not ctx:
        if ctx: crypto.EVP_CIPHER_CTX_free(ctx)
        if cipher: crypto.EVP_CIPHER_free(cipher)
        raise RuntimeError("OpenSSL AES-KWP unavailable")
    key_buffer = ctypes.create_string_buffer(key)
    iv = ctypes.create_string_buffer(bytes.fromhex("A65959A6"))
    source = ctypes.create_string_buffer(data)
    output = ctypes.create_string_buffer(len(data) + 16)
    written, final = integer(), integer()
    try:
        # EVP_CIPHER_CTX_FLAG_WRAP_ALLOW, defined by OpenSSL's public evp.h.
        crypto.EVP_CIPHER_CTX_set_flags(ctx, 1)
        if (crypto.EVP_CipherInit_ex(ctx, cipher, None, key_buffer, iv, int(encrypt)) != 1
                or crypto.EVP_CipherUpdate(ctx, output, ctypes.byref(written), source, len(data)) != 1
                or crypto.EVP_CipherFinal_ex(ctx, ctypes.byref(output, written.value), ctypes.byref(final)) != 1):
            raise ValueError("OpenSSL AES-KWP integrity or input failure")
        return output.raw[:written.value + final.value]
    finally:
        crypto.EVP_CIPHER_CTX_free(ctx)
        crypto.EVP_CIPHER_free(cipher)
        for buffer in (key_buffer, source, output):
            ctypes.memset(buffer, 0, ctypes.sizeof(buffer))


def read(path, limit, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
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
            or job["suite"] not in ("RSA-OAEP-3072-SHA256-Citadel-context-v1", "RSA-OAEP-3072-SHA256-AES-256-KWP-Citadel-context-v1")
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
        kwp = job["suite"] == "RSA-OAEP-3072-SHA256-AES-256-KWP-Citadel-context-v1"
        material_path = directory / "seed"
        wrapping_key = None
        if kwp:
            wrapping_key = os.urandom(32)
            material_path = directory / "aes-key"
            with material_path.open("xb") as target:
                os.chmod(target.fileno(), 0o600)
                target.write(wrapping_key)
            (directory / "wrapped-material").write_bytes(openssl_kwp(wrapping_key, seed, True))
        subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-keyform", "DER",
                        "-inkey", str(directory / "public.der"), "-in", str(material_path),
                        "-out", str(directory / "ciphertext"), "-pkeyopt", "rsa_padding_mode:oaep",
                        "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256",
                        "-pkeyopt", "rsa_oaep_label:" + label], check=True)
        ciphertext = (directory / "ciphertext").read_bytes()
        if len(ciphertext) != 384:
            raise ValueError("expected RSA3072 ciphertext")
        if kwp:
            wrapped = (directory / "wrapped-material").read_bytes()
            if len(wrapped) != size + 8:
                raise ValueError("expected canonical AES-KWP ciphertext")
            ciphertext += wrapped
    if len(ciphertext) != 384 + (size + 8 if kwp else 0):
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