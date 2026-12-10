# Pure Ed25519 software signing

Create a native key with type `Ed25519` or algorithm name `ec-sign-ed25519`
under an active KEK, then activate it. A domain-scoped credential with `sign`
can post `{"message_hex":"696e766f696365"}` to
`POST /api/v2/kms/keys/{id}/sign-message`. The input is the original message
encoded as hex. Empty messages are accepted. The decoded limit is 65,536 bytes.
The response identifies the immutable key ID and version and contains the
64-byte signature as 128 hexadecimal characters.

This operation implements pure Ed25519. Its algorithm hashes internally as
specified by RFC 8032. Applications supply the original bytes. Ed25519ph and
Ed25519ctx have separate input and domain rules and are unsupported by this
operation. The ECDSA digest operation and ML-DSA message operation reject an
Ed25519 key. [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)

A credential with `read` in the key's domain can retrieve a retained version's
public key from `GET /api/v2/kms/keys/{id}/versions/{version}/public-key`.
The default and `?format=raw` return 32 public bytes in `RFC-8032-raw` format.
`?format=spki-der` returns 44 DER bytes and `?format=spki-pem` returns 113 ASCII
bytes. SHA-256 covers the decoded bytes or exact PEM string including the final
newline. Ed25519 SPKI uses absent algorithm parameters. The service parses the
persisted public key and rejects malformed or weak keys before exporting it.
[RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html)

Save the PEM string, decode the signature hex, and independently verify a
nonempty message with

```sh
openssl pkeyutl -verify -pubin -inkey public.pem -rawin \
  -sigfile signature.bin -in original-message.bin
```

OpenSSL 3.5.5 `pkeyutl` rejects an empty input file while allocating its oneshot
buffer. The functional script additionally uses OpenSSL's EVP verification API
for empty-message verification and records the library version. Exact published
empty-message signature bytes are also covered by the RFC vector test.

Rotation produces an independent seed and public key. Historical enabled public
versions remain available for verification. The native capability binds the
exact message bytes and is consumed on use. Its time bounds are rechecked after
key-lock and custody waits. [Execution authorization](EXECUTION_AUTHORIZATION.md)
Domain, key state, version state,
policy, wrapping-parent and audit gates precede signing. Disabled, revoked,
destroyed or retired material is denied. The encrypted backup retains wrapped
seeds. Recovery requires the configured master custody, retained credential
authority, revocation journal and checkpoint.

This is a software signing profile using pinned `ed25519-dalek =3.0.0` with
zeroization and PKCS#8 support. A device-root wrapping configuration does not
move leaf signing into a token. The API `fips` feature retains this software
signer. Its certification and deployment scope require separate evidence.
Ed25519 is a classical interoperability capability. Citadel's PQ signature
profile remains ML-DSA-65.

Run the executable functional check with

```sh
python3 scripts/security/ed25519_signing.py \
  /absolute/path/to/citadel-api /absolute/path/to/citadel receipt.json
cargo test --locked -p citadel-signer --features classical-signing \
  --test ed25519_vectors -- --include-ignored
cargo test --locked -p citadel-keystore --test ed25519_authorization
```

The disposable script verifies binary, empty and maximum-length messages,
malformed and oversized input rejection, independent OpenSSL verification,
scope/domain/purpose separation, disabled-version denial and recovery,
historical exports, restart, encrypted restore and denied access after stale
restore using independently retained revocations.
