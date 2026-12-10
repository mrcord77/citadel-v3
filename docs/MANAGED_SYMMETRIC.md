# Managed AES-256-GCM

The `Symmetric` key type provides managed AES-256-GCM with service-generated nonces. Its native purpose is `managed-symmetric-encryption` and its immutable algorithm ID is `aes256-gcm`. It is a separate purpose from the existing hybrid envelope and MAC keys. Each version holds 32 random secret bytes wrapped under a native KEK. Public-key retrieval and other cryptographic purposes reject this key type.

## Provisioning and requests

Create a key with `POST /api/keys`, specifying `key_type` as `Symmetric` and a parent KEK. Activate it through the existing lifecycle operation. The algorithm is fixed by the key type. The API assigns the `default-managed-aes` policy when no policy is specified. The offline CLI accepts `--key-type symmetric`; operators can specify `--policy default-managed-aes` before opening the store with the API.

`POST /api/v2/kms/keys/{id}/symmetric-encrypt` requires `data-encrypt` scope and domain access. Its JSON request contains `plaintext_hex` and `aad_hex`. The service returns a `citadel-managed-aes256gcm-v1` blob containing the key ID, version, 12-byte nonce and ciphertext with its full 16-byte tag. The nonce comes from the operating system CSPRNG. Requests cannot select it.

`POST /api/v2/kms/keys/{id}/symmetric-decrypt` requires `data-decrypt` scope and domain access. Supply the blob and the original `aad_hex`. The response contains the exact recovered bytes as `plaintext_hex`. Repeated authorized reads are supported. The message limit is 512 KiB and the caller AAD limit is 64 KiB. Empty messages and binary input are supported.

Applications retain the returned blob and AAD with the application record. The caller AAD should identify its record and use. Citadel authenticates the fixed format, actual domain, key ID, version and length-delimited caller AAD. Altering any of these bindings causes decryption to fail. Application permissions within an authorized domain remain the application's responsibility.

The cryptographic boundary validates an unforgeable StateEnforcer capability bound to the key, domain, operation, complete plaintext/AAD or complete ciphertext/nonce/version/AAD. Legacy envelope or MAC capabilities cannot substitute for it. The actual keystore type, state, selected version, wrapping hierarchy and policy are checked before secret use.

## Retained invocation budget

Managed AES encryption requires the independently retained revocation journal and checkpoint configured through `CITADEL_REVOCATION_DIR` and `CITADEL_CHECKPOINT_DIR`. Initialize this authority through `citadel backup init-revocations` before its first use. Keep both directories outside the data directory and retain the current authority when recovering a backup. File-backed encryption fails closed when this authority is absent or unavailable. Existing hybrid and MAC profiles retain their own custody contracts.

The default maximum is 2^32 invocation reservations per logical AES key across its versions. The API policy inherits the existing default DEK rotation and cryptoperiod settings and adds the retained budget. `CITADEL_MANAGED_AES_DEFAULT_MAX_ENCRYPTIONS` can set a lower positive default. Zero, malformed values and values above 2^32 prevent startup. An existing retained limit can become stricter and cannot be raised through stale metadata, an older backup or a higher process default. Allocate a new key for a new lifetime budget.

Every encryption reserves its slot durably in the retained checkpoint before AES-GCM executes. The reservation is serialized across processes sharing that authority. A metadata failure, cancellation or lost response may consume a slot without returning ciphertext. A retry chooses a fresh nonce and reserves another slot. The metadata usage count is a local copy and can be older than the retained high-water count after a restore. The authority decides whether another invocation is allowed.

The reservation survives restoring older key metadata. Decryption consumes no encryption slot and remains available for authorized retained versions after the encryption budget is exhausted. Strict cryptoperiod expiration, key revocation, unusable wrapping custody or a disabled/destroyed version still denies reads. Rolling back or losing the independently retained authority is outside this recovery contract. The in-memory backend models reservations for ephemeral tests and retains neither keys nor counters after process loss.

## Lifecycle and assurance scope

Rotation generates a fresh AES secret under the same purpose and retains old versions for authorized decryption. Existing primary selection and reversible version state apply. Native parent migration preserves the secret and authenticated ciphertext identity. The encrypted backup and restore path retains historical AES versions. Delayed per-version destruction currently rejects this purpose pending its own destruction qualification.

Decrypt failures have an opaque response and use the existing response floor and dummy work at the API boundary. These functional tests do not qualify timing behavior. The data primitive in this profile is RustCrypto AES-GCM. A FIPS-feature envelope build does not establish validated managed-AES execution or an approved operating environment.

## Reproduce the checks

The retained fixture contains four NIST CAVP AES-256-GCM cases with 96-bit IVs and full tags, plus a Citadel binding case independently computed with Python cryptography. The NIST download returned HTTP 403 during acquisition. The mirrored CAVP file is pinned by PyCA commit and SHA-256 in the fixture. Passing these vectors supplies an internal correctness check. [NIST CAVP vectors](https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes)

```sh
cargo test --locked -p citadel-keystore --lib managed_aes -- --test-threads=1
cargo test --locked -p citadel-keystore --lib revocations::usage -- --test-threads=1
python3 scripts/security/managed_aes_vectors.py
python3 scripts/security/managed_aes_recovery.py /path/to/citadel-api /path/to/citadel /new/receipt.json
```

The HTTP rehearsal stores ciphertext in SQLite, recovers exact synthetic invoices after rotation, offline parent migration and encrypted backup restoration, and verifies credential and key revocation. It also checks malformed inputs, wrong purpose, changed AAD and tags, concurrent nonce generation, size limits and wrapping-custody outage. A separate three-invocation case restores a two-invocation backup after the third invocation and checks refusal of a fourth, exact historical reads and refusal during retained-authority outage.

The native operation rechecks capability TTL and any attached validity window after waiting for key ownership and custody, before starting cryptographic work. Expired queued requests withhold results. [Execution authorization](EXECUTION_AUTHORIZATION.md)

For standard AES-GCM clients, the separate raw purpose exposes explicit versions and exact caller AAD. [Raw GCM operations](RAW_GCM.md)
