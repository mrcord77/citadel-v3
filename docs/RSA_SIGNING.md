# Software RSA signatures

Citadel supports two native RSA-3072 signing purposes through the pinned AWS-LC provider.

| Key type | Algorithm ID | Input | Output |
|---|---|---|---|
| RsaPss3072Sha256 | rsa-sign-pss-3072-sha256 | 32-byte SHA-256 digest | 384-byte RSA-PSS signature |
| RsaPkcs13072Sha256 | rsa-sign-pkcs1-3072-sha256 | 32-byte SHA-256 digest | 384-byte PKCS#1 v1.5 signature |

PSS uses MGF1-SHA256 and a fresh 32-byte salt. PKCS#1 v1.5 uses the standard SHA-256 DigestInfo encoding. The profiles match the corresponding Google Cloud KMS algorithm parameters. These classical signatures provide interoperability for applications that require RSA. Use the separately supported ML-DSA profile for post-quantum signatures. [Google algorithm reference](https://docs.cloud.google.com/kms/docs/algorithms)

Generate either key under an active KEK using the normal key creation endpoint or CLI. Its immutable type selects the padding and digest. POST `/api/v2/kms/keys/KEY_ID/sign-digest` with `{"digest_hex":"SHA256_HEX"}` requires the sign scope and access to the key's domain. The response identifies the actual active primary version and includes its signature as hex. Applications verify that returned version against the matching versioned public key. The input is the already computed digest of the application's exact message bytes.

Get `/api/v2/kms/keys/KEY_ID/versions/VERSION/public-key?format=spki-pem` or `format=spki-der` with read scope. The default is DER. The optional `checksum=crc32c` follows the standard public export contract. Rotation creates independent RSA material. Historical public keys remain available while their versions are enabled. Backup and master-key rewrapping use the same encrypted material paths as the existing RSA-OAEP keys. Decryption remains a separate immutable key purpose.

Verify a PSS signature using `openssl dgst -sha256 -verify public.pem -signature signature.bin -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 -sigopt rsa_mgf1_md:sha256 message.bin`. Use `-sigopt rsa_padding_mode:pkcs1` for PKCS#1 v1.5. Decode the response's signature hex to bytes first.

The software profile is qualified using independent OpenSSL verification, public CAVP vectors, live authorization and lifecycle checks, and a VM restoration with the source disk absent. The selected sizes are 3072 bits and SHA-256. Qualification for additional RSA variants, hardware custody, distributed writers and FIPS-approved operation remains open.

Reproduce the functional campaign with `python3 scripts/security/rsa_signing.py /path/to/citadel-api /path/to/citadel receipt.json` inside a disposable Linux namespace. Set `CITADEL_VM_RSA_SIGN=1` for the clean-restore VM harness.
