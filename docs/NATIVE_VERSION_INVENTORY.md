# Native version inventory

The v2 KMS version GET and list responses add an `inventory` object containing
typed `purpose` and `algorithm` identifiers. These describe native dispatch,
not Google algorithm equivalence, provider availability, authorization, custody,
certification, or permission to operate on a revoked/destroyed key.

| Existing key type | Accepted native suite inputs | Purpose | Algorithm |
|---|---|---|---|
| Root | absent | hierarchy-protection | citadel-x25519-mlkem768 |
| Domain, KeyEncrypting | absent, x25519-mlkem768, p384-mlkem1024 | hierarchy-protection | corresponding Citadel envelope |
| DataEncrypting | absent, x25519-mlkem768, p384-mlkem1024 | envelope-encryption | corresponding Citadel envelope |
| DataEncrypting | xwing-hqc1-v51-experimental | dual-provider-record-outer | citadel-x25519-mlkem768 |
| HybridIdentity | absent | envelope-encryption | citadel-x25519-mlkem768 |
| Signing | absent; dedicated signing-key generation | asymmetric-sign | ml-dsa-65 |

An absent suite is the legacy X25519/ML-KEM-768 envelope. Domain and KEK HTTP
creation accepts `wrapping_suite`; DEK creation accepts `record_suite`.
Experimental dual-provider HTTP creation remains feature-gated. Its native key
is the outer envelope key, not an X-Wing or HQC private key. Those providers have
separate records and qualification. HybridIdentity currently uses the same data
envelope dispatch; this inventory does not assert a separate identity protocol.

The inventory is derived from the owning key's type and the selected historical
version's suite. Inventory adds no stored fields or setters. Rotation preserves
these dispatch inputs. Signing uses ML-DSA-65 regardless of envelope-suite data;
normal generation rejects explicit signing suites. The primary revision described
below is an additive storage field. The public version DTO is still an
explicit allowlist and never serializes `KeyVersion` itself.

Generation rejects unsupported type/suite combinations. Data encrypt/decrypt
reject hierarchy and signing keys; signing rejects non-signing keys. The decrypt
type gate precedes ciphertext parsing, replay reservation and secret unwrapping.
The existing dual-provider purpose gate remains in place. Broader policy,
provider, per-version state and new algorithm families remain separate work.

Tests exercise all 13 accepted type/suite combinations at the native boundary,
both versions after rotation, actual key parsers and crypto dispatch, negative
operation/generation controls, and legacy storage roundtrips. Default HTTP tests
cover 12 combinations, historical listing and restart. Optional provider feature
qualification remains with its owner team.

The additional primary test covers 16 concurrent rotations through one Keystore,
17 retained versions, current-version encryption, and historical/current canaries
after reopening file storage. It does not qualify multiple writers, power-loss
durability, explicit primary selection or independently enabled version states.

Rotation allocates one above the highest retained version, independent of the
current pointer and storage ordering. Duplicate or zero version IDs, a missing
current version, an empty history, or exhausted `u32` numbering reject rotation
before new key generation or secret unwrapping. These errors leave stored metadata
unchanged. The primary selector below uses this allocation rule. Per-version
enable/disable remains separate work.
# Primary selection

`GET /api/v2/kms/keys/{id}/primary` returns `key_id`, `version` and
`primary_revision` under read permission. `POST` on that path requires manage
permission and `{"version":1,"expected_revision":1}`. The target must be in
the caller's domain, the key active, and the version retained with non-destroyed
material and the same native purpose/algorithm as the current primary.

The persistent revision starts at zero for legacy records and increments on each
primary change or rotation. A stale request returns 409, including after the primary
changes away and back. A request selecting the current version at the current
revision succeeds without a write. Invalid bodies return 400; unknown/inaccessible
keys return 404; corrupt history, revision exhaustion or storage failure return 503.
StateEnforcer denial returns 403. No secret unwrap occurs during selection.

Selection and rotation share the existing per-key mutation lock and publish one
metadata replacement. This qualifies one Keystore instance over a single-writer
backend, not multiple writers, distributed transactions or power-loss durability.
Historical ciphertext keeps its version binding. The legacy key response's `version`
now reports the selected primary. Version listing/get retain their existing shapes.

This is a primary revision, not an optimistic revision for all resource metadata.
Per-version disabled and destruction-scheduled states remain unimplemented; existing
key-wide lifecycle denial still applies. Do not use older writers after adoption:
they discard the revision on serialization. Ordinary rollback/restore is not protected
by this revision; retained revocation authority remains a separate requirement.
