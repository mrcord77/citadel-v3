# Native pure ML-DSA signing parameters

The existing `Signing` key type and default functions remain ML-DSA-65. `MlDsa87` (`ml-dsa-87` in discovery and inventory) selects ML-DSA-87 explicitly. Both use the existing pinned RustCrypto `ml-dsa` 0.1.0-rc.9 provider. No dependency or provider upgrade is part of this change, and conformance results do not imply an independent audit or a validated FIPS module.

| Parameter | Public key bytes | Signature bytes | Stored seed bytes | Public SPKI DER bytes | Public PEM bytes |
|---|---:|---:|---:|---:|---:|
| ML-DSA-65 | 1952 | 3309 | 32 | 1974 | 2726 |
| ML-DSA-87 | 2592 | 4627 | 32 | 2614 | 3595 |

Create the explicit `MlDsa87` key under a KEK through ordinary key creation, activate it, then call `POST /api/keys/{id}/sign` with `payload_hex`. The exact message bytes are signed with pure ML-DSA, empty context and deterministic signing randomness. Verification uses `/api/verify` and the returned actual key version. No application digest or prehash is substituted. The algorithm is fixed by the key's immutable purpose and selects generation, rotation, signing, verification and public-key encoding together.

Version-specific exports support raw FIPS 204 public key bytes, SPKI DER and PEM, including the existing optional SHA256/CRC32C integrity contract. Historical eligible versions remain available after rotation; version disabling, destruction and revocation retain their existing service rules. The same registered-purpose policy gate and key-wide persisted usage counter apply to both ML-DSA parameters. Old-backup rollback of signing usage is still outside that counter's assurance; see [policy accounting](MLDSA_POLICY_ACCOUNTING.md).

CNA remains ML-DSA-65 with its existing suite and format. Issuing a CNA using an ML-DSA-87 key is rejected without a signing charge. The current idempotent general-create endpoint remains restricted to native default-suite DataEncrypting keys; this change does not add durable signing-key creation. This change does not add ML-DSA-44, HashML-DSA, nonempty contexts, composite signatures or hardware ML-DSA signing. It does not upgrade custody operator signatures or reinterpret any existing records.

## Published conformance materials

The [FIPS 204 standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) specifies the selected parameters. The pinned provider's [version-specific documentation](https://docs.rs/ml-dsa/0.1.0-rc.9/ml_dsa/) exposes both parameter sets. Fixture provenance in `citadel-signer/tests/fixtures/mldsa-public-acvp-sources.json` pins the public NIST ACVP-Server source at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` and records both complete source hashes.

The extracted public test keys are not service keys. Fifty published key-generation cases cover public keys and expanded private encodings for both 65 and 87. Four external pure empty-context signature cases (deterministic and randomized for each parameter) cover published-signature verification, with changed-signature rejection. The deterministic cases also require exact published signature reproduction from their public fixture expanded private keys. Production storage continues to retain wrapped seeds; expanded fixture key loading exists only under `cfg(test)`. Remaining NIST cases use other contexts, prehash or internal interfaces outside this exposed contract and are not claimed here.

## Stored signing material coherence

Native signing now compares the selected version's stored public key with the public key derived from its unwrapped seed, using the same expanded signing key that then performs the signature. An inconsistent or malformed public key withholds both raw signing and CNA issuance without an operation charge. No private bytes enter the error. The check runs before the existing post-sign authorization freshness, persisted usage and required audit delivery gates. Correct metadata, legacy65 keys,87 keys and existing signatures retain their algorithms and wire formats.

The comparison concerns public data. It is not a claim about constant-time private computation. The stored usage count still has the backup rollback limit documented above. The standalone signer primitive remains usable without keystore metadata; the service uses the checked helper to bind its own version record.
