"""Customer-side G12 transport fixture; NOT a native import endpoint.

Uses maintained cryptography/OpenSSL RSA-OAEP and RFC5649 AES-KWP. The
candidate descriptor is a test contract pending native control-plane wiring.
Only public descriptors and encrypted packets may be retained as evidence.
"""
import base64
import hashlib
import json
import re

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding
import os

FORMAT = "citadel-native-aes-import-fixture-v1"
SUITE = "RSA-OAEP-3072-SHA256-AES-256-KWP"
FIELDS = {"format", "suite", "job_id", "key_id", "parent_id", "domain_id",
          "issuer_id", "algorithm", "protection", "expires_unix", "public_key"}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate descriptor field")
        result[key] = value
    return result


def descriptor(raw, approved_sha256, *, now_unix):
    """Validate an independently approved exact public descriptor, fail closed."""
    if not isinstance(raw, bytes) or len(raw) > 8192:
        raise ValueError("descriptor exceeds bound")
    if hashlib.sha256(raw).hexdigest() != approved_sha256:
        raise ValueError("descriptor approval mismatch")
    job = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(job, dict) or set(job) != FIELDS:
        raise ValueError("unsupported descriptor fields")
    if (job["format"] != FORMAT or job["suite"] != SUITE
            or job["algorithm"] != "aes-256-gcm"
            or job["protection"] != "software"):
        raise ValueError("unsupported native import profile")
    for name in ("job_id", "key_id", "parent_id", "domain_id"):
        if not isinstance(job[name], str) or not re.fullmatch(r"[0-9a-f]{32}", job[name]):
            raise ValueError("invalid scoped identity")
    if not isinstance(job["issuer_id"], str) or not 0 < len(job["issuer_id"].encode("utf-8")) <= 128:
        raise ValueError("invalid authenticated issuer")
    if type(job["expires_unix"]) is not int or not now_unix < job["expires_unix"] <= now_unix + 604800:
        raise ValueError("expired or excessive job lifetime")
    public = serialization.load_der_public_key(base64.b64decode(job["public_key"], validate=True))
    if (not isinstance(public, rsa.RSAPublicKey) or public.key_size != 3072
            or public.public_numbers().e != 65537):
        raise ValueError("RSA3072 exponent 65537 required")
    return job, public


def label(raw):
    # Exact approved bytes, no cross-language JSON reserialization.
    return hashlib.sha256(b"Citadel native AES import fixture v1\x00" + raw).digest()


def wrap(raw, approved_sha256, material, *, now_unix):
    """Return only ciphertext. Material is customer-local synthetic input.

    Python bytes are not guaranteed to be zeroized. This fixture must not be
    used as a recipient custody implementation or with production credentials.
    """
    job, public = descriptor(raw, approved_sha256, now_unix=now_unix)
    if not isinstance(material, bytes) or len(material) != 32:
        raise ValueError("exactly 32 bytes of AES256 material required")
    wrapping_key = os.urandom(32)
    encrypted_key = public.encrypt(wrapping_key, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=label(raw)))
    encrypted_material = aes_key_wrap_with_padding(wrapping_key, material)
    packet = encrypted_key + encrypted_material
    if len(packet) != 424:
        raise ValueError("unexpected wrapping packet length")
    return {"format": FORMAT, "job_id": job["job_id"],
            "descriptor_sha256": approved_sha256,
            "wrapped": base64.b64encode(packet).decode("ascii")}
