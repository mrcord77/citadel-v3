# Raw authenticated AES-GCM

Citadel provides raw AES-128-GCM and AES-256-GCM as separate immutable key purposes. Generate `RawAes128Gcm` or `RawAes256Gcm` through `POST /api/keys` with a native KEK parent, then activate the key. The request aliases `raw-aes128-gcm` and `raw-aes256-gcm` also work. The offline CLI accepts those aliases. Specify `--policy default-raw-gcm` for the API default budget policy on a CLI-generated key. Each version contains 16 or 32 random secret bytes wrapped through the native KEK hierarchy. Native inventory reports `raw-symmetric-encryption` with `aes128-gcm` or `aes256-gcm`.

## Requests and interoperability

`POST /api/v2/kms/keys/{id}/raw-encrypt` requires `data-encrypt` scope and domain access. Supply the explicit `key_version`, `plaintext_hex` and `aad_hex`. Both binary inputs can be empty. Each has a 65,536-byte limit. The service generates a fresh random 12-byte IV from the operating system CSPRNG. The encryption request accepts the three documented fields.

```json
{"key_version":1,"plaintext_hex":"00ff8041","aad_hex":"62696c6c696e6700"}
```

The response contains `algorithm`, `key_id`, `key_version`, `iv_hex`, `ciphertext_hex` and `tag_hex`. Ciphertext length equals plaintext length. The full authentication tag occupies 16 bytes and is returned separately. The IV occupies 12 bytes. For a standard AES-GCM client that expects a combined buffer, concatenate decoded `ciphertext_hex` and `tag_hex`.

`POST /api/v2/kms/keys/{id}/raw-decrypt` requires `data-decrypt` scope and domain access. Supply `{"blob": RESPONSE_OBJECT, "aad_hex": ORIGINAL_AAD_HEX}`. A valid request returns `{"plaintext_hex":"EXACT_RECOVERED_BYTES"}`. The requested historical version must remain enabled and retained. Repeated authorized reads are supported.

Raw GCM authenticates the exact caller AAD verbatim. Applications retain and authenticate their key/version selection, IV, tag and record mapping. Put application record identity into AAD when it should participate in authentication. The operation capability binds the actual key ID, domain, explicit version and all plaintext or ciphertext/IV/tag/algorithm/AAD inputs. The raw format carries standard AES-GCM bytes for independent clients. The managed symmetric format retains its separate domain/key/version binding and endpoints. [Managed format](MANAGED_SYMMETRIC.md)

The key type fixes the AES size across rotation and restores. Managed, envelope, signing and MAC purposes are rejected at the raw boundary. An altered IV, tag, ciphertext or AAD fails authentication. The full tag and 96-bit IV are required. Raw decryption uses the existing opaque failure response and response floor. Separate timing qualification applies to that mitigation.

## Authorization, audit and retained usage

The library consumes an unforgeable one-shot capability at operation admission. It rechecks the capability's time window after lock/custody waits and immediately before the cryptographic primitive. Scoped conditional credentials with `data-encrypt` or `data-decrypt` permissions qualify these raw routes. Their external validity window is carried to execution. The raw boundary rechecks conditional credential state after collecting the request body. Conditional use of other cryptographic routes has its separately documented scope.

An unavailable required audit append withholds ciphertext or plaintext. File-backed raw encryption requires `CITADEL_REVOCATION_DIR` and `CITADEL_CHECKPOINT_DIR` outside recoverable key metadata. It reuses the independently retained AES invocation authority. Every encryption reserves its slot durably before AES-GCM executes. A cancellation, failed audit, ambiguous write or lost response can consume a slot. A retry uses a fresh IV and another reservation.

The hard lifetime budget is 2^32 encryptions per key across all retained versions. The API's `default-raw-gcm` policy uses `CITADEL_RAW_GCM_DEFAULT_MAX_ENCRYPTIONS` to set a lower limit from 1 through 2^32. A retained lower limit survives stale metadata and a higher process default. Rotation preserves that lifetime budget. Authorized historical decryption consumes no encryption slot. Loss or rollback of the independent authority requires its own recovery procedure.

## Lifecycle and qualification

Rotation generates fresh AES material of the same immutable size. Enabled historical versions can encrypt or decrypt when current key policy permits it. Disabling a selected version rejects both operations. Native KEK rotation, parent migration and encrypted backup/restore preserve historical raw ciphertext access. Revoked keys and credentials remain denied through retained-authority recovery. Delayed version destruction retains its separately qualified purpose restrictions.

The primitive uses the RustCrypto software AES-GCM implementation. The profile's implemented operations are authenticated GCM with service-generated encryption IVs. Caller-selected encryption IVs, CBC, CTR, hardware symmetric execution and raw-key import remain separate work. The pending-key fixture executable prepares public known test keys under an existing disposable KEK for interoperability qualification.

The local harness compares the Rust provider against eight published AES-GCM vectors and an independent OpenSSL EVP client. It measures exact ciphertext/tag and plaintext bytes in both directions at the API, including empty inputs, arbitrary bytes and the maximum sizes. It exercises altered inputs, purpose/role/domain separation, authorization expiry, audit failure, concurrent budgets, version/KEK rotation, parent migration and stale restore. The VM option additionally exports raw encrypted backups and independent authority to a second guest boot with the source disk detached.

```sh
cargo build --locked -p citadel-api -p citadel-cli
cargo build --locked -p citadel-keystore --example raw_gcm_fixture
cc -Wall -Wextra -Werror scripts/security/raw_gcm_openssl.c -lcrypto -o raw-gcm-openssl
python3 scripts/security/raw_gcm_recovery.py target/debug/citadel-api target/debug/citadel \
  target/debug/examples/raw_gcm_fixture ./raw-gcm-openssl raw-gcm-results.json
```

Use `CITADEL_VM_RAW_GCM=1`, `CITADEL_RAW_GCM_FIXTURE_HELPER` and `CITADEL_RAW_GCM_REFERENCE` with `clean_restore_vm.sh` for the two-boot rehearsal. Its package disk contains synthetic recovery material and remains private. Qualification is local software execution and VM recovery. Independent hosts, physical storage power loss and external review retain their own scope.