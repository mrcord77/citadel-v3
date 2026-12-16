# Experimental Linux PKCS#11 client module (G53)

The separate Linux module in `pkcs11/` exposes a Cryptoki 2.40 function table with selected later mechanism extensions. It serves existing Citadel keys in a disposable loopback lab. The envelope FFI and the [device-root client](DEVICE_ROOT_PROVIDER.md) remain separate.

## Replay

Use Linux with GCC, OpenSC, p11-kit development headers defining ML-DSA, OpenSSL 3.5 development libraries, Python development headers, cffi and cryptography. Start from the repository root with API and CLI set to absolute executable paths. The builder consumes the p11-kit header layout directly. Set PKCS11_HEADER for a nonstandard installation.

```sh
src=$PWD/pkcs11
mkdir token-build && cd token-build
python3 "$src/build.py"
gcc -Wall -Werror -I/usr/include/p11-kit-1/p11-kit "$src/client.c" -ldl -o client
python3 "$src/rehearse.py" "$API" "$CLI"
```

The rehearsal creates synthetic keys, restarts the service, checks slot and mechanism discovery with OpenSC and loads the shared library from a separate C program. Two sessions exercise binary invoice recovery, signature verification, malformed PIN refusal, private attribute refusal, changed signature and ciphertext, buffer sizing, logout and revocation between signing initialization and execution. A successful run writes receipt.json with hashes. Use a new directory each time.

## Supported profile

Set CITADEL_TOKEN_PORT to the local API port. CITADEL_TOKEN_ED25519 and CITADEL_TOKEN_RSA hold Citadel key IDs for Ed25519 and RSA-3072 OAEP SHA-256 keys. Their CKA_ID values are single bytes 01 and 02. Supply a disposable domain-scoped API token as the user PIN through the client with read, sign and asymmetric-decrypt scopes. The module retains it in Python memory until logout or session teardown. Memory erasure is not guaranteed.

Private signing and decryption use Citadel. Public verification and encryption use cached public keys locally, so these operations cannot enforce live revocation. The module checks the signing response version. Provision and manage keys with the service API. Set CITADEL_TOKEN_ED25519_VERSION and CITADEL_TOKEN_RSA_VERSION independently before login. Each defaults to 1. Reopen the client with fresh settings after rotation. Signing asks the service for its active version and checks the returned version before copying a signature to the caller. A stale handle receives CKR_KEY_CHANGED. The service may already have performed the signing operation. RSA decryption requests the pinned version.

Ed25519 SignUpdate/SignFinal and VerifyUpdate/VerifyFinal buffer up to 65536 bytes in client memory and perform one pure Ed25519 operation. This is a compatibility extension, without a prehash. RSA remains single-part. The external client compares multipart and single-call signatures, retries short buffers, verifies different chunk boundaries, observes a rotation during signing, then repeats the binary invoice round trip on version two before revocation.
## December 16 extensions

Read-only remains the default. The OpenSSL and Java rehearsals leave key management in the service. The [OpenSSL client](../pkcs11/openssl/README.md) uses Ed25519, RSA-OAEP and pure ML-DSA-65. Set CITADEL_TOKEN_MLDSA65 to a signing key ID (object ID 03). The module retrieves DER public data and checks each signature with libcrypto. ML-DSA is a signature algorithm. This does not test ML-KEM encapsulation through PKCS#11.

The [Java application](../pkcs11/java/README.md) uses CITADEL_TOKEN_RSASIGN for an RSA-3072 PKCS#1 SHA-256 key (ID 04). CITADEL_TOKEN_RSASIGN_CERT selects a DER certificate with the same modulus and exponent. The module checks that association. Certificate trust is the application's responsibility. Both new key IDs accept a _VERSION suffix as above. The test certificate is issued by an ephemeral lab CA.

For the C rehearsal only, CITADEL_TOKEN_GENERATE_PARENT enables read-write sessions. A synthetic credential with manage scope provisions and activates Ed25519 pairs under that parent. See the exact required templates in [client.c](../pkcs11/client.c). The private template requires sensitive, nonextractable signing keys. C_DestroyObject accepts only the generated private handle with the original credential in the same loaded module, revokes and destroys the entire pair in Citadel, and invalidates both handles. The managed objects' IDs are service key IDs. Inventory of generated handles is process-local. After a process exit, use Citadel administration to find and manage retained keys. An interrupted create/activate or revoke/destroy may leave a pending or revoked key requiring reconciliation. Arbitrary imports and C_CreateObject are unsupported.

A killed service returned no signature to a pending call. After restart on the same endpoint the same client session explicitly initiated a new sign operation and verified its result. The module never transparently replays the failed operation. Four Java workers and four OpenSSL processes exercised concurrent callers. This does not establish broad Cryptoki conformance, production credential handling, hardware isolation or independent assurance. Use synthetic fixtures only.

See [regional recovery](REGIONAL_SERVICE.md) for G60.
