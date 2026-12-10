"""Tink client-side AES-256-GCM with a Citadel native record key protecting each DEK."""
import argparse
import base64
import hashlib
import os
import re
import struct
import sys

from tink import aead, TinkError
from managed_objects import http_client


class CitadelRecordKek(aead.Aead):
    def __init__(self, post, key_id, resource):
        if not re.fullmatch(r"[0-9a-f]{32}", key_id) or not resource:
            raise ValueError("expected a native key ID and application resource")
        self.post = post
        self.key_id = key_id
        self.record = hashlib.sha256(resource.encode("utf-8")).hexdigest()

    def fields(self, associated_data):
        return {"aad": hashlib.sha256(associated_data).hexdigest(), "context": "tink-envelope-dek-v1"}

    def encrypt(self, plaintext, associated_data):
        if not 0 < len(plaintext) <= 4096:
            raise TinkError("invalid envelope key length")
        result = self.post(f"/api/v1/keys/{self.key_id}/records/{self.record}/encrypt",
                           dict(self.fields(associated_data), plaintext=base64.b64encode(plaintext).decode("ascii")))
        if result["key_id"] != self.key_id or not 0 < result["key_version"] <= 0xffffffff:
            raise TinkError("unexpected wrapping key")
        return struct.pack(">I", result["key_version"]) + bytes.fromhex(result["ciphertext_hex"])

    def decrypt(self, ciphertext, associated_data):
        if not 4 < len(ciphertext) <= 32768:
            raise TinkError("invalid wrapped key length")
        version = int.from_bytes(ciphertext[:4], "big")
        if not version:
            raise TinkError("invalid key version")
        # The v1 transport requires a timestamp for JSON decoding. Decryption
        # authenticates the ciphertext, key version, record ID, context and AAD.
        # An informational wall-clock field is omitted from the wrapped key.
        blob = dict(key_id=self.key_id, key_version=version, ciphertext_hex=ciphertext[4:].hex(),
                    encrypted_at="1970-01-01T00:00:00Z")
        result = self.post(f"/api/v1/records/{self.record}/decrypt", dict(self.fields(associated_data), blob=blob))
        key = base64.b64decode(result["plaintext"],validate=True)
        if not 0 < len(key) <= 4096:
            raise TinkError("invalid recovered envelope key")
        return key


def envelope(post, key_id, resource):
    aead.register()
    return aead.KmsEnvelopeAead(aead.aead_key_templates.AES256_GCM, CitadelRecordKek(post, key_id, resource))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["encrypt","decrypt"])
    parser.add_argument("key_id")
    parser.add_argument("resource", help="stable application object identity")
    parser.add_argument("--aad", default="")
    args = parser.parse_args()
    primitive = envelope(http_client(os.environ["CITADEL_API_URL"], os.environ["CITADEL_API_KEY"]),
                         args.key_id,args.resource)
    operation = primitive.encrypt if args.mode == "encrypt" else primitive.decrypt
    sys.stdout.buffer.write(operation(sys.stdin.buffer.read(), args.aad.encode("utf-8")))
