# Native version inventory

For an offline, version-specific view of populated child wrapping references, use
the [direct native dependency query](NATIVE_DEPENDENCIES.md). Its declared scope
and retirement limits apply separately from the dispatch inventory below.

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
provider and new algorithm families remain separate work.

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
unchanged. The primary selector below uses this allocation rule.
# Primary selection

`GET /api/v2/kms/keys/{id}/primary` returns `key_id`, `version` and
`primary_revision` under read permission. `POST` on that path requires manage
permission and `{"version":1,"expected_revision":1}`. The target must be in
the caller's domain, the key active, and the version retained with non-destroyed
material, enabled, and the same native purpose/algorithm as the current primary.

The persistent revision starts at zero for legacy records and increments on each
primary change, version enablement change or rotation. A stale request returns 409, including after the primary
changes away and back. A request selecting the current version at the current
revision succeeds without a write. Invalid bodies return 400; unknown/inaccessible
keys return 404; corrupt history, revision exhaustion or storage failure return 503.
StateEnforcer denial returns 403. No secret unwrap occurs during selection.

Selection and rotation share the existing per-key mutation lock and publish one
metadata replacement. This qualifies one Keystore instance over a single-writer
backend, not multiple writers, distributed transactions or power-loss durability.
Historical ciphertext keeps its version binding. The legacy key response's `version`
now reports the selected primary. Version listing/get also expose a `disabled` boolean.

This is a primary revision, not an optimistic revision for all resource metadata.
Destruction-scheduled states remain unimplemented; existing key-wide lifecycle denial
still applies. Do not use older writers after adoption: they discard the revision
and disabled flag on serialization. Ordinary rollback/restore is not protected
by this revision; retained revocation authority remains a separate requirement.

## Reversible version enablement

`POST /api/v2/kms/keys/{id}/versions/{version}/state` requires manage permission
and a strict body such as `{"disabled":true,"expected_revision":0}`. It returns
`key_id`, `version`, `disabled` and `primary_revision`. Read the revision from the
primary GET. Active keys with retained, non-destroyed versions are eligible.
Legacy versions deserialize as enabled. Changes share the primary revision and
mutation lock; matching current-revision no-ops succeed, stale requests return 409.
Invalid bodies return 400, inaccessible keys 404, state/management denial 403,
and invalid history, exhausted revisions or storage failure 503. Ordinary rate,
admission, body-limit and cooperative deadline rules apply.

Disabling the primary leaves its pointer intact. New encryption fails until an
enabled primary is selected, the version re-enabled, or rotation succeeds. Rotation
creates an enabled version and preserves older disabled flags; providers requiring
the old secret for rotation can deny rotation while it is disabled. Historical
decrypt denies a disabled version before parsing, replay reservation or unwrap.
Seal, unwrap (including parent KEKs), sign and service-side verification also deny
disabled versions. Public keys already exported remain usable outside this service.
Re-enable does not restore revoked keys or destroyed material. It preserves secret
material and version identity; exact historical ciphertext recovery remains possible.

Direct operations on the same key serialize with state changes in one Keystore.
Parent-version checks use the snapshot loaded during unwrap; disabling a parent
does not cancel an already-started descendant operation. Public-only child encryption
does not unwrap its parent. This is local reversible state, not a cascade tombstone,
distributed fence, rollback-resistant denial or transactional audit outbox. State
changes emit metadata-only audit events after persistence. Full destruction scheduling,
provider-feature qualification and multi-writer lifecycle transactions remain open.
# Revision-bound rotation

`POST /api/v2/kms/keys/{id}/rotate` takes only `expected_revision` (unsigned
64-bit integer), requires manage permission in the key's domain, and checks
StateEnforcer authorization. It returns `key_id`, the new `version`, and the
committed `primary_revision`. The existing unconditional rotation route is unchanged.

The store checks the revision under the same mutation lock as rotation, primary
selection and version enablement, before generating or unwrapping secrets. One
metadata replacement commits the new enabled version, primary and incremented
revision. Competing attempts at the same revision produce at most one committed
version. A stale retry returns 409 even after restart or a later manual rotation.
Read primary/version metadata to reconcile 503/504 or lost responses; do not
automatically replace the expected revision and retry an unknown outcome.

The revision-bound manual operation is also used by the opt-in
[explicit one-shot scheduler](SCHEDULED_ROTATION.md). The scheduler retains its
latest operation and rechecks the issuer before due execution. Both use one
Keystore and single-writer storage. Ordinary restore may roll back the revision;
older writers must not modify these records. Audit remains separate from metadata
commit. Provider effects before a failed commit are not rolled back.

RawAes128Gcm and RawAes256Gcm report purpose raw-symmetric-encryption with aes128-gcm and aes256-gcm respectively. Their immutable raw purpose is retained across rotation and backup recovery. [Raw GCM operations](RAW_GCM.md)
