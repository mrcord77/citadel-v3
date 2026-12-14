"""Customer invoice oracle checks only; no Rust/process qualification."""
import unittest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from native_import_process_rehearsal import invoice


class CustomerInvoiceTests(unittest.TestCase):
    # Frozen synthetic example; independent literal AAD avoids calling the
    # invoice builder's identity encoder when checking the retained ciphertext.
    ciphertext = bytes.fromhex(
        "2870bf7cac8ba377ad22e2f8c5861508f1f6ee5a8614361f5d4787e07b0672d72179"
        "c38cc0b366b804d11d81e1e4494c87360e8da59ca3ce168db62ea69b31d5c615f8c7b1"
    )
    aad = (b"\xffcitadel-managed-aes256gcm-v1"
           b"\x00\x00\x00\x00\x00\x00\x00\x20" + b"1" * 32
           + b"\x00\x00\x00\x00\x00\x00\x00\x20" + b"2" * 32
           + b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x14customer-invoice-g12")

    def test_original_ciphertext_and_plaintext_are_pinned(self):
        plaintext = AESGCM(bytes(range(32))).decrypt(bytes(range(12)), self.ciphertext, self.aad)
        self.assertEqual(plaintext, b"original customer invoice before import publication\x00\xff")
        blob = invoice("11" * 16, "22" * 16, bytes(range(12)))
        self.assertEqual(bytes.fromhex(blob["ciphertext_hex"]), self.ciphertext)

    def test_regenerated_material_cannot_decrypt_original_invoice(self):
        with self.assertRaises(InvalidTag):
            AESGCM(b"\x65" * 32).decrypt(bytes(range(12)), self.ciphertext, self.aad)

    def test_domain_identity_and_customer_aad_are_authenticated(self):
        for modified in (self.aad.replace(b"1" * 32, b"3" * 32),
                         self.aad.replace(b"2" * 32, b"4" * 32),
                         self.aad[:-1] + b"3"):
            with self.subTest(aad=modified.hex()), self.assertRaises(InvalidTag):
                AESGCM(bytes(range(32))).decrypt(bytes(range(12)), self.ciphertext, modified)


if __name__ == "__main__":
    unittest.main()
