"""Intended-behavior checks using fresh synthetic customer material only."""
import base64
import hashlib
import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding
import native_aes_import_fixture as fixture


class NativeImportFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.recipient = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.public = cls.recipient.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def job(self, **changes):
        job = dict(format=fixture.FORMAT, suite=fixture.SUITE,
                   algorithm="aes-256-gcm", protection="software", expires_unix=2000,
                   public_key=base64.b64encode(self.public).decode())
        job.update({name: str(i) * 32 for i, name in enumerate(
            ("job_id", "key_id", "parent_id", "domain_id", "issuer_id"), 1)})
        job.update(changes)
        raw = json.dumps(job, separators=(",", ":")).encode()
        return raw, hashlib.sha256(raw).hexdigest()

    def test_customer_material_round_trip(self):
        raw, digest = self.job()
        original = bytes(range(32))  # public synthetic test pattern
        packet = fixture.wrap(raw, digest, original, now_unix=1000)
        encrypted = base64.b64decode(packet["wrapped"], validate=True)
        self.assertEqual(len(encrypted), 424)
        key = self.recipient.decrypt(encrypted[:384], padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
            label=fixture.label(raw)))
        self.assertEqual(aes_key_unwrap_with_padding(key, encrypted[384:]), original)
        self.assertEqual(set(packet), {"format", "job_id", "descriptor_sha256", "wrapped"})

    def test_only_exact_aes256_material(self):
        raw, digest = self.job()
        for size in (0, 16, 24, 31, 33, 64):
            with self.subTest(size=size), self.assertRaises(ValueError):
                fixture.wrap(raw, digest, bytes(size), now_unix=1000)

    def test_approved_descriptor_required(self):
        raw, digest = self.job()
        with self.assertRaises(ValueError):
            fixture.wrap(raw + b" ", digest, bytes(32), now_unix=1000)

    def test_profile_scope_and_expiry_refusals(self):
        for changes in ({"algorithm": "xwing"}, {"protection": "hsm"},
                        {"expires_unix": 1000}, {"expires_unix": True},
                        {"expires_unix": 605801}, {"domain_id": ""},
                        {"issuer_id": ""}, {"extra": "unsupported"}):
            raw, digest = self.job(**changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                fixture.wrap(raw, digest, bytes(32), now_unix=1000)

    def test_actual_credential_ids_are_bound_without_hex_assumption(self):
        for issuer in ("ck_bootstrap", "service-account:billing", "?quipe"):
            raw, digest = self.job(issuer_id=issuer)
            job, _ = fixture.descriptor(raw, digest, now_unix=1000)
            self.assertEqual(job["issuer_id"], issuer)
            self.assertNotEqual(fixture.label(raw), fixture.label(self.job(issuer_id=issuer + "x")[0]))

    def test_duplicate_fields_refused(self):
        raw, _ = self.job()
        raw = b'{"protection":"software",' + raw[1:]
        with self.assertRaises(ValueError):
            fixture.descriptor(raw, hashlib.sha256(raw).hexdigest(), now_unix=1000)

    def test_all_scope_fields_bound_into_label(self):
        raw, _ = self.job()
        for name in ("job_id", "key_id", "parent_id", "domain_id", "issuer_id"):
            changed, _ = self.job(**{name: "a" * 32})
            self.assertNotEqual(fixture.label(raw), fixture.label(changed))

    def test_non_rsa3072_recipient_refused(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = other.public_key().public_bytes(serialization.Encoding.DER,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)
        raw, digest = self.job(public_key=base64.b64encode(public).decode())
        with self.assertRaises(ValueError):
            fixture.wrap(raw, digest, bytes(32), now_unix=1000)

    def test_existing_pinned_public_kwp_positive_vectors(self):
        corpus = Path(__file__).resolve().parents[2] / "citadel-kem/testdata/aes_kwp_wycheproof.json"
        raw = corpus.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "e89624734deeba8bb937acba5381a5cb137c7050bf8bfd0bd70bd8438170b436")
        checked = 0
        for group in json.loads(raw)["testGroups"]:
            if group["keySize"] != 256:
                continue
            for row in group["tests"]:
                if row["result"] != "valid":
                    continue
                key, message, ciphertext = (bytes.fromhex(row[name]) for name in ("key", "msg", "ct"))
                with self.subTest(case=row["tcId"]):
                    self.assertEqual(aes_key_wrap_with_padding(key, message), ciphertext)
                    self.assertEqual(aes_key_unwrap_with_padding(key, ciphertext), message)
                checked += 1
        self.assertEqual(checked, 25)


if __name__ == "__main__":
    unittest.main()
