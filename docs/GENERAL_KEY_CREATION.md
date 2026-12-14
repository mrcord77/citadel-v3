# Retrying general native key creation

`POST /api/keys` accepts an optional `Idempotency-Key` header for native `DataEncrypting`, `Mac` and signing keys beneath an active native KEK. Keep the same header value, credential identity and request when the caller loses a response. The result remains `201 {"key_id":"..."}` and the newly generated key remains pending until the normal activation operation. Requests without the header keep their existing behavior, including creating a new identity on each call.

Header values contain 1–128 ASCII letters, digits, underscores or hyphens. Send exactly one header. The opt-in profile accepts a bounded nonempty name, parent KEK ID and optional policy ID. DataEncrypting accepts either native record suite. Mac accepts HMAC-SHA224, SHA256, SHA384 or SHA512 and defaults to SHA256. A digest change on retry returns 409. Signing accepts ML-DSA-65/87, P-256/P-384/secp256k1, RSA-PSS/PKCS1-SHA256 and Ed25519; pure SLH-DSA requires its explicit build feature. Signing rejects record/wrapping suite and MAC-algorithm parameters. A selected signing policy must be registered and apply to the immutable purpose. Wrapping-suite overrides, remaining key types and the experimental suite are refused by this profile. It requires single-writer file metadata. Distributed PostgreSQL provisioning is not covered and refuses this opt-in operation.

The existing manage scope and owning-domain restrictions still apply. The service refreshes credential authority and checks the parent/domain before reserving and again before delivering the result. A key-handle credential does not gain general creation access. Conditional or workload credentials remain subject to their existing route restrictions.

The service reserves a random key ID and the principal/request binding durably before generating material. Concurrent matching retries share that identity. A conflicting name, parent or policy returns 409. If a process stops after native material is saved, retry recovers those exact bytes. A required creation-confirmation audit append precedes result delivery. An append failure withholds success; after repair/restart, retry must reuse the retained identity. A completed reservation whose material is unavailable returns 503 and does not silently generate a replacement. A withdrawn key returns 409, an inactive credential returns 401, and an unavailable/withdrawn parent or domain is refused. Identity replay does not reactivate or reverse withdrawal.

The creation ledger is bounded to 10,000 entries and does not expire or reuse operation IDs automatically. Current credentials must remain authorized; replacing a credential with another identity does not inherit its old operation namespace. A reservation stays bound to the original creation request and the first native version must remain retained. This profile does not promise replay after arbitrary metadata edits or discarded state.

## Recovery and format

Creation reservations use catalog schema 4. Existing schemas 1–3 remain readable and their serialization is unchanged when no reservations are present. Older software must not write schema 4. Existing key handles preserve the newer schema when they publish their own changes.

Use `backup create-native` and `restore-native` to retain the catalog together with native key material. The attachment validates each reservation against its authenticated inventory and permits a pending reservation whose material was not committed yet. Standalone key-only archives do not contain the creation ledger and do not preserve this operation namespace. Retain the configured metadata checkpoint/floor and current credential/revocation authorities during recovery. Rolling back or discarding the ledger and its independent rollback controls can forget completed operations; this is distinct from process-restart recovery.

## Functional rehearsal

```sh
cargo test --locked --offline -p citadel-keystore reserved_generation
CITADEL_VM_GENERAL_CREATION=1 bash scripts/security/clean_restore_vm.sh BASE_INPUTS API CLI NEW_RESULTS
```

The disposable ext4 VM test measures actual behavior: concurrent retries, conflicting requests, a caller that never reads its response, a hard process cut after key material is committed but before audit/publication completes, failed audit append, unavailable material, credential/key/parent withdrawal, and exact record encryption/decryption. It checks actual wrapped-material fingerprints and rejects mismatched archive metadata. The second guest receives only the retained native package, replays a surviving creator's operation without minting another key, recovers its original canary, and refuses the withdrawn creator before and after service restart. A host run on C: that could not create the required FIFO is retained as an environment/control failure, not counted as a pass.

These results cover the opt-in default native DEK/file profile. The newer signing provisioning extension has its own source tests and rehearsal below. Distributed provisioning and a second physical computer require separate implementation/qualification.

With inherited resource policy enabled, the parent KEK needs an eligible named binding. Current inherited denials also apply to retries. To exercise concurrent retries, a policy update, service restart, recovery of the original invoice and the separate crash-cut rehearsal in a disposable guest, set `CITADEL_VM_CREATE_WITH_POLICY=1` on the existing VM command.

## Inspecting an operation after caller loss

`GET /api/v2/kms/key-creation-operations/OPERATION_ID` reports the durable state of the caller's original `Idempotency-Key`. Use the same credential identity that created the reservation. Each read preserves the original request validity limits, refreshes the current manage permission and checks the original active parent, domain and configured inherited policy. Existing conditional credentials and workload JWTs retain their qualified route restrictions.

The response contains `operation_id`, `operation_type` set to `native-key-creation`, `status`, `cancellation_supported` set to `false`, and `result`. A `reserved` operation has `result` set to `null`. Its reservation may already have saved native material while confirmation or publication remains pending. A `completed` operation has `result` set to `{"key_id":"..."}` and records that creation publication finished. Activation is still a separate operation, and subsequent key lifecycle changes retain their normal effects. A poll observes the durable marker at one point during the request. Repeating the original POST resumes pending work. The marker describes the retained creation publication, and the original POST drives execution. A later failed retry can leave a previously completed marker intact.

The read preserves reservation identity and material. Deletion and cancellation are unsupported because committed material and retained recovery packages can depend on that identity. A DELETE receives HTTP 405. The operation remains in the bounded creation ledger under its original retention rules.

An unknown ID or an ID belonging to a different principal returns 404. Read-only credentials receive 403. Revocation of the creator receives 401, and withdrawal of the parent/domain or an applicable inherited denial refuses the status request. PostgreSQL uses its separately documented transactional operation endpoint; this native creation status requires the same file profile as creation.

The functional campaign checks status after a real creation is interrupted by a hard process cut, after restart and after recovery of the native package on a fresh VM. A GET or HEAD for creation status checks the native audit chain without waiting for its append lock. If a writer holds that lock or the chain reports failure, the service returns 503 and withholds the status. Retry after the writer finishes or the audit condition is repaired. Ordinary decrypt and mutation requests retain their required audit checks. The earlier implementation could leave the status poll waiting while an append was stalled. It confirms a reserved operation becomes completed using the same key material, proves an abandoned completed response can be inspected, and verifies permission withdrawal and unsupported cancellation preserve the ledger.

To check the published response schema against the saved guest responses, run the following from the repository root in a Python environment with PyYAML, jsonschema and openapi-spec-validator. The checker requires both durable states and changes each response in five ways to verify that the schema rejects incorrect values.

```sh
python3 scripts/security/check_creation_status_contract.py NEW_RESULTS/general-creation.json
```

## Record suite and retries

Omitting `record_suite` and selecting `x25519-mlkem768` explicitly refer to the same request. Select `p384-mlkem1024` to reserve a P-384 key. Retrying a reserved operation with a different suite returns HTTP 409. The native backup validates the original key version against its reservation. Existing default-suite reservations retain their earlier representation. Restore a catalog containing P-384 reservations with a version that understands those reservations. The experimental dual-provider profile remains outside this operation.

## Resumable native signing provisioning

The signing extension uses the same `201 {"key_id":"..."}` result and the existing credential-scoped operation-status API. The initial key remains pending. A matching repeat has the same purpose, parent, name and policy ID. Switching a curve, signing family, RSA padding profile or policy on the same operation returns409. Feature-disabled SLH and unknown/inapplicable selected signing policies return400 before adding a reservation. No automatic algorithm fallback is performed. Manage/domain/inherited-policy checks run before reserving and again before delivery; status repeats the same admission checks. This is single-writer native software custody with an ordinary active KEK; PostgreSQL, device custody and live-provider parents remain outside the reserved generation profile.

A closed `signing` request variant binds the exact signing type. Earlier default DEK, P-384 and MAC serializations and the operation-index domain separator stay unchanged. Newly written signing reservations require a reader that understands this variant. Never run an older writer against the new catalog or its native backup. Native backup validates the immutable signing purpose and first version against the reservation. The clean-guest qualification below covers eight default signing profiles.

ML-DSA-65's existing generator now has an internal explicit-identity entry point, preserving its existing public generation interface. The reservation selects that ID before generating/wrapping the32-byte seed. Other signing types use their existing maintained provider generation paths with the reserved ID. Retries after committed material never regenerate that material. A required creation audit fault withholds success, and resuming confirms the original bytes. A lost client response can be recovered through status or an identical POST. Disabled algorithms and unavailable policies are not silently substituted.

A small compatible standard-library client is provided:

```sh
export CITADEL_API_TOKEN=YOUR_EXISTING_MANAGE_CREDENTIAL
python3 examples/resumable_signing_key.py --base-url https://kms.example \
  --operation invoices-signing-001 --parent KEK_ID --name invoices --key-type Ed25519
python3 examples/resumable_signing_key.py --base-url https://kms.example \
  --operation invoices-signing-001 --status
```

Keep the same operation, credential identity and arguments on retry. The client rejects non-loopback plaintext HTTP. It does not activate keys, cancel operations, retain secrets or introduce an SDK compatibility claim.

### Qualification commands and current state

```sh
cargo test --locked -p citadel-keystore reserved_generation
python3 scripts/security/signing_provisioning.py API CLI RECEIPT.json
# Separately for the opt-in profile, with an independently capable OpenSSL build:
python3 scripts/security/signing_provisioning.py API CLI SLH_RECEIPT.json --include-slh --openssl OPENSSL_3_5_OR_NEWER
```

The functional script is designed to observe real concurrent matching creates, an altered-purpose retry, forbidden creators and parameters, discarded responses, actual key-material fingerprints, status/restart, a hard process cut after material persistence while audit is blocked, exact resumption, signatures and withdrawal. Classical signatures are independently verified by OpenSSL with a changed-message negative control. ML-DSA uses the existing native verification endpoint and a changed-message control; independent ML-DSA provider qualification remains in the original algorithm packet. It uses real Linux FIFO/process controls, and it treats a missed interruption boundary as a failed control.

The default signing profiles subsequently passed the Linux recovery experiment below on one hosted physical machine.

### Native catalog restore rehearsal for signing

The added `signing_provisioning_recovery.py` program exports a real native catalog-attached archive with one completed and one post-material/pre-publication reservation for each of the eight default signing profiles. Each pending reservation is observed with material on disk while its required audit append is blocked; the service process is killed and the audit path repaired. The retained package includes only synthetic custody/credential material, the archive and newer independent credential/revocation authorities. Keep that package private; its public receipts contain no fixture credentials.

A same-runner fresh-directory check is runnable in Linux CI:

```sh
python3 scripts/security/signing_provisioning_recovery.py same-runner API CLI RECOVERY.json
```

It hides the original source path, restores into a new directory using only the package, checks both original completed and reserved status markers, resumes each operation twice without changing any original key material or increasing key count, verifies the original completed signatures, produces and verifies fresh signatures for every recovered key, restarts and repeats the checks. A revoked creator and a key revoked after archive creation remain refused using the separately retained current authorities. This check expressly reports a fresh directory on the same runner, not a detached disk or independent host.

The existing source-detached VM harness has a new hook:

```sh
CITADEL_VM_SIGNING_CREATION=1 CITADEL_VM_ACCEL=kvm \
  bash scripts/security/clean_restore_vm.sh BASE_INPUTS API CLI NEW_RESULTS
```

The prepare guest writes the package to the explicit recovery disk. The restore guest never receives the source disk and requires `/source` to be absent. It independently restores the signing catalog and runs the same exact-identity/material/status/signature/withdrawal checks. The prepare receipt uses disk extraction and a serial SHA256 check. The restore package stays mounted read-only: its public receipt travels in numbered bounded serial chunks with strict completeness/uniqueness and SHA256 validation. A lost or changed chunk fails evidence collection. This default hook exercises eight profiles. The standalone same-runner command may add `--include-slh --openssl VERIFIED_OPENSSL35` when the candidate was built with SLH support; a source-detached SLH guest needs a separately staged capable verifier.

Minimal targeted Rust filters are `signing_reservation_encoding_is_closed_and_preserves_legacy_requests` and `reserved_signing_recovers_required_audit_failure_without_replacing_material`, in the `citadel-keystore` package. Existing `reserved_dek_retries_preserve_real_material_and_withdrawal` and `required_generation_audit_failure_resumes_without_replacement` remain the backwards-compatibility checks. At revision 29ee401, two separately booted Ubuntu guests completed preparation and restore. The recovery guest opened the archive with the source disk detached. Across 206 HTTP operations, it recovered the exact signing material for eight completed and eight interrupted reservations, created zero extra keys, and denied both the withdrawn key and the revoked creator. [Hosted execution and receipt](https://github.com/mrcord77/citadel-v3/actions/runs/48736687177)
