# Verify a versioned public key before using it

The native public-key endpoint returns the key ID, version, algorithm, format, byte count and SHA-256 digest. Add the optional query parameter `checksum=crc32c` to request a CRC-32C integer as well. Both checksums cover the actual raw or DER bytes, or the ASCII PEM text including its final newline. Existing clients receive their original response shape by default.

Retrieve the response over the authenticated service connection. Supply the expected identity and algorithm from your application configuration. The following example writes the verified RSA public key to stdout and uses the export saved in `response.json`.

```sh
go build -o verify-public-key examples/verify_public_key.go
./verify-public-key -key "$EXPECTED_KEY_ID" -version 2 \
  -algorithm rsa-decrypt-oaep-3072-sha256 -format SubjectPublicKeyInfo-PEM < response.json
```

For that example, request `GET /api/v2/kms/keys/{id}/versions/2/public-key?format=spki-pem&checksum=crc32c`. Use an independently obtained expected version and key ID. The verifier checks the identity, version, algorithm, encoding, length and both checksums before emitting any key bytes. A failed check returns a nonzero exit code. Check the exit status before replacing a previously trusted key. CRC-32C and SHA-256 in one response help detect accidental corruption. Authenticating the service connection supplies the trust in that response.

The software export profiles include ML-DSA-65 and ML-DSA-87, Ed25519, ECDSA P-256/P-384/secp256k1, RSA-OAEP-3072/SHA256, RSA-PSS-3072/SHA256 and RSA-PKCS1-3072/SHA256. The RSA signing profiles support DER and PEM with the same optional checksum.

The independent Go client uses the standard library's Castagnoli implementation. The local rehearsal compares two versions in all native signing and RSA public export formats, parses DER and PEM using OpenSSL and deliberately alters outputs. [Functional rehearsal](../scripts/security/public_key_integrity.py)

Google Cloud KMS also asks clients to verify the resource name and checksum when retrieving public keys. Citadel uses its own HTTP resource fields and response format. [Google Cloud KMS integrity guidance](https://docs.cloud.google.com/kms/docs/data-integrity-guidelines)