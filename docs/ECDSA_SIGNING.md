# ECDSA software signing

Create a key with type `EcdsaP256` or `EcdsaP384` under an active native KEK, then activate it. Give the application the `sign` scope in that domain. Send `{"digest_hex":"…"}` to `POST /api/v2/kms/keys/{id}/sign-digest`. P-256 requires exactly 32 bytes of SHA-256 and P-384 requires exactly 48 bytes of SHA-384. The application computes the digest of the original message once. The response identifies the key version and contains the DER-encoded ECDSA signature as hex.

A caller with `read` in that domain can retrieve a version's SubjectPublicKeyInfo from `GET /api/v2/kms/keys/{id}/versions/{version}/public-key?format=spki-pem`. Save the returned PEM including its final newline. For a P-384 signature, decode the signature hex into a binary file and run `openssl dgst -sha384 -verify public.pem -signature signature.der invoice.bin`. Use `-sha256` for P-256. Rotation creates a fresh key pair. Historical public keys remain accessible according to the key and version state.

The two profiles are classical interoperability options. Citadel's post-quantum signing purpose continues to use ML-DSA-65. The native signing authority, retained credentials and wrapping KEK must also be available during restore. The Linux functional rehearsal rotates both curves, verifies each signature against the original binary invoice with OpenSSL, rejects changed input, restores a key backup with separately retained credentials, signs with the restored primary, and denies signing after key revocation. Run `python3 scripts/security/ecdsa_signing.py /path/to/citadel-api /path/to/citadel receipt.json`. [Reference software signing algorithms](https://docs.cloud.google.com/kms/docs/algorithms#elliptic_curve_signing_algorithms)

The signing feature uses RustCrypto ECDSA 0.17.1 and requires Rust 1.87 or later. The Citadel API and CLI retain their workspace toolchain requirements.

The native boundary rechecks capability time bounds after key-lock and custody
waits, so an expired queued request cannot start signing. The initial one-shot
validation still applies. [Execution authorization](EXECUTION_AUTHORIZATION.md)

The keystore validates the digest length for the selected curve before requesting private key material. A wrong-length digest leaves the usage counter untouched. The regression test supplies unreadable wrapped key material to distinguish input rejection from an attempted unwrap on both curves.

Both native ECDSA key types support delayed version destruction and whole-key metadata retirement in the documented single-writer file profile. A scheduled version immediately denies signing. Execution retains a permanent version denial before clearing native material. Retirement requires prior destruction and cleared declared holds, and preserves the identity tombstone across stale or missing metadata recovery. Native deadline tests inject elapsed time. [Version destruction](VERSION_DESTRUCTION.md), [Metadata retirement](NATIVE_METADATA_RETIREMENT.md)
