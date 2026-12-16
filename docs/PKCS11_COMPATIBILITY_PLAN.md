# Experimental Linux PKCS#11 client module (G53)

The separate Linux module in `pkcs11/` exposes a Cryptoki 2.40 function table with an EdDSA extension. It serves existing Citadel keys in a disposable loopback lab. The envelope FFI and the [device-root client](DEVICE_ROOT_PROVIDER.md) remain separate.

## Replay

Use Linux with GCC, OpenSC, p11-kit development headers, Python development headers, cffi and cryptography. Start from the repository root with API and CLI set to absolute executable paths. The builder consumes the p11-kit header layout directly. Set PKCS11_HEADER for a nonstandard installation.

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
The read-only module does not implement key generation, creation, destruction, transparent version changes, or general mechanism compatibility. Do not use production credentials or assume hardware isolation. Multi-client concurrency, broad application compatibility, conformance and independent review remain open.

See [regional recovery](REGIONAL_SERVICE.md) for G60.
