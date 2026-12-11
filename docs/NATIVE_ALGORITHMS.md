# Native algorithm contracts

Authenticated readers can query `GET /api/v2/kms/algorithms` for the native keystore algorithm IDs, supported purposes, formats and operation semantics. The catalog describes native operations available in this API. Permission to operate on any particular key is checked on that operation. Optional provider services publish their capabilities through their own service boundaries.

`ec-sign-ed25519` signs exact original message bytes with the software Ed25519
profile. Its separate message endpoint accepts up to 65,536 bytes including an
empty message. Public export supports raw Ed25519 and SPKI DER/PEM.
[Pure Ed25519 signing](ED25519_SIGNING.md)

The `aes256-gcm` algorithm provides the separate managed symmetric purpose. Its service nonce and authenticated blob bind domain, key, version and caller AAD. Retained invocation authority is required for file-backed encryption. [Managed symmetric operations](MANAGED_SYMMETRIC.md)

The native IDs include `citadel-x25519-mlkem768`, `citadel-p384-mlkem1024`, `ml-dsa-65` and the `hmac-sha224`, `hmac-sha256`, `hmac-sha384`, `hmac-sha512` MAC algorithms. The two encryption IDs describe the complete Citadel hybrid envelope, including its authenticated context and server-generated AES-GCM nonce. A caller uses the existing envelope endpoints. Pure ML-DSA-65 signs the supplied message bytes with empty context and no prehash. HMAC authenticates exact message bytes under a separate immutable `Mac` purpose and algorithm. [MAC operations](HMAC_KEYS.md)

## Retrieve a historical signing public key

`GET /api/v2/kms/keys/{id}/versions/{version}/public-key` returns the selected ML-DSA-65 public key, including after a newer version becomes primary. It requires `read` scope and access to the owning domain. The response contains the immutable key ID and numeric version, purpose, algorithm, `FIPS-204-raw` format, `hex` encoding, 1952-byte length and SHA-256 of the decoded public bytes.

For an X.509 public-key container, append `?format=spki-der`. The response uses the same hex encoding and SHA-256 fields. It contains the 1,974-byte DER SubjectPublicKeyInfo with the ML-DSA-65 algorithm identifier and absent parameters. Save the decoded bytes to a DER file for use with a verifier that supports ML-DSA-65. For PEM, request `?format=spki-pem` and save the `public_key_pem` string including its final newline. Its SHA-256 covers the exact 2,726 PEM bytes. The default raw export remains 1,952 bytes. [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)

The checksum detects accidental corruption. Applications must authenticate the API connection and retain the trusted key ID, version and expected algorithm when they distribute or cache a public key. A checksum received together with a replacement public key authenticates neither one.

Only active or rotated signing and asymmetric-decrypt keys with enabled, retained versions are returned. Missing, wrong-purpose, cross-domain, disabled, destroyed or terminally revoked versions return the same `404` response. Malformed persisted public bytes return `503`. Export only inspects public metadata and uses no secret unwrapping operation. Revocation can stop future exports and online verification. Applications that retain an exported public key apply their own revocation policy when they verify offline.

The older current-version `/api/keys/{id}/verifying-key` endpoint remains available for existing integrations.

## Replay the functional check

Build `citadel-api` and `citadel-signer --example verify_public` with the repository lockfile, then run

```sh
python3 scripts/security/version_public_keys.py \
  /absolute/path/to/citadel-api \
  /absolute/path/to/verify_public \
  /absolute/path/to/receipt.json
```

The disposable HTTP rehearsal signs an invoice, exports its public key, rotates, verifies the original signature with the historical exported key, rejects a changed invoice and the wrong key, restarts, and repeats verification. It also checks the checksum, exact public fields, domain isolation, scopes, wrong purpose, disabled versions and revocation. The Rust verifier uses the same pinned ML-DSA implementation. To check the same fresh
signatures with the independent Go CIRCL implementation, build the verifier and
supply both a results file and the additional executable as arguments:

```sh
(cd citadel-kem && go build -mod=readonly -o /tmp/citadel-verify-mldsa65 ./interop/verify-mldsa65)
python3 scripts/security/version_public_keys.py target/debug/citadel-api \
  target/debug/examples/verify_public results.json /tmp/citadel-verify-mldsa65
```

The Go verifier receives only the public key, message, signature and expected
verdict. This exercises pure ML-DSA-65 with an empty context. Other purposes
and algorithms require their own qualification.

For classical P-256 and P-384 digest signing, see [ECDSA software signing](ECDSA_SIGNING.md).

The raw symmetric purpose offers AES-128-GCM and AES-256-GCM with exact caller AAD, an explicit version, a service-generated IV and a separate full tag. Its profiles interoperate with standard AES-GCM clients. [Raw GCM operations](RAW_GCM.md)

The software asymmetric-decrypt purpose publishes `rsa-decrypt-oaep-3072-sha256`. Public keys export as SPKI DER/PEM, with explicit historical versions. External senders use OAEP SHA256/MGF1SHA256 and an empty label. [RSA-OAEP interoperability](RSA_OAEP.md)

To check an exported key before using it, request its CRC-32C and verify the expected key ID, version and algorithm together with both checksums. [Public-key integrity](PUBLIC_KEY_INTEGRITY.md)
