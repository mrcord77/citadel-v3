# Stage 1 default review scope

Reviewers can start with the native file-backed service. The early baseline at `1786805` includes the HTTP admission changes, managed AES, retained metadata retirement and ECDSA signing described below. The PostgreSQL, external provider and alternate cryptographic builds have separate scope and evidence. The project tracks independently assessed assurance separately from local test results.

The local branch now also includes raw AES-GCM, RSA-OAEP-3072/SHA-256 and native recovery of the key catalog. The release notes identify the exact candidate and restore behavior tested for each. [Local results](releases/stage1-local.md)

The tenant operation rehearsal exercises fourteen individual credential scopes against nine operations in two tenants. Successful reads recover the exact invoice, writes are opened by an independent credential, and MAC results are checked against a known-good tag, and OpenSSL verifies Ed25519 signatures and supplies RSA ciphertexts. [Executable role matrix](../scripts/security/tenant_operation_roles.py)

## Where to review the current native operations

| Operation | API and storage boundary | Behavior exercised |
|---|---|---|
| Envelope and stored-record operations | [Record handlers](../citadel-api/src/record_operations.rs) | Covers replay-protected decrypt, repeated authorized stored reads and migration. The router and shared decrypt response floor remain in the API main module. |
| Managed AES | [API](../citadel-api/src/managed_aes.rs) and [keystore](../citadel-keystore/src/managed_aes.rs) | The retained usage limit survived a stale restore. Historical keys recovered the original invoice bytes. |
| ECDSA | [HTTP](../citadel-api/src/ecdsa_operations.rs), [authorized keystore operation](../citadel-keystore/src/ecdsa_keys.rs), [signature implementation](../citadel-signer/src/classical.rs) | OpenSSL verified both curves against the original invoice after rotation and restore. A revoked key could no longer sign. |
| Ed25519 | [HTTP](../citadel-api/src/ed25519_operations.rs), [authorized classical operations](../citadel-keystore/src/ecdsa_keys.rs), [primitive adapter](../citadel-signer/src/ed25519.rs) | Candidate cb218eb signs exact bounded messages, exports historical keys and retains denials on restore. OpenSSL independently verifies binary and empty messages. |
| Default DEK creation and status | [Creation contract](GENERAL_KEY_CREATION.md) | One ID identifies one creation after a lost response. Status reads recheck the caller and distinguish a durable reservation from a completed key. Audit storage availability affects both operations. |
| RSA signing | [Algorithms and public key formats](RSA_SIGNING.md) | The native software provider signs with two RSA-3072 profiles. OpenSSL checks the digest, padding and public key independently. |
| Logical placement | [Named handle location policy](LOCATION_POLICY.md) | The operator selects the home and permitted fallback. Recovery exercises the same key and policy in a second guest on the same host. |
| Destruction and retirement | [Version destruction](../citadel-keystore/src/version_destruction.rs), [metadata retirement](../citadel-keystore/src/keystore_retirement.rs), [retained authority](../citadel-keystore/src/revocations_retirement.rs) | Checks covered retention holds, stale or missing local files, and offline CLI behavior. |
| PostgreSQL catalog | [Transactions](../citadel-api/src/catalog_postgres.rs) and [schema](../citadel-api/src/catalog_schema.sql) | Concurrent API requests produced one committed outcome and one durable event for each acknowledged metadata operation. Recovery of an older database snapshot has its own qualification requirement. |

The [release record](releases/stage1-local.md) identifies the tested revisions, profile-specific results and dependency exceptions.

## Extracted HTTP boundary (G49/G50, A9/A2)

`citadel-api/src/request_limits.rs` owns ingress rate middleware, active-handler
admission, cooperative deadline enforcement and body collection. Its only parent
dependencies are `Shared`, `ApiError` and `new_request_id`. Exported functions and
constants are visible only to the parent module. It does not own router assembly,
authentication, credential rate charging, token-bucket storage or maintenance.
Token-bucket storage and maintenance now live in `rate_limiter.rs`.

`main.rs::build_app` still composes the router. Incoming requests pass admission
and its deadline, audit health, CORS, ingress rate accounting, authentication,
credential active-request admission, body collection, then the endpoint. Axum layers execute in reverse registration
order. Responses unwind through those layers. Each guard preserves its exact
`/health` exemption. The existing constants remain 128 handlers, 30 seconds and
2 MiB. Error text, status codes, request IDs and Retry-After behavior are unchanged.

Admission holds an owned semaphore permit across the downstream future. Completion,
error, cancellation and timeout release it. A deadline cannot interrupt blocking
work or undo a committed mutation. Body limits count collected bytes, not total
process memory. The rate middleware charges IP/global budgets; authenticated
credential charging and per-operation tenant admission are in [request authorization](../citadel-api/src/request_authorization.rs). Earlier charges are not refunded.

The extraction moves the production block verbatim except for `pub(super)`
visibility. The receipt checks that equivalence, unchanged router assembly and
unchanged extraction-stage test fixtures. Existing `bounded_rate_tests.rs` exercises actual Router
services for cancellation, exact budgets, health, deadline and body boundaries.
The full API suite also exercises the retained G06/G07 endpoints. These in-process
functional scenarios are not a fresh Linux network or optional-provider run.

The subsequent G49 change samples refill time after acquiring each IP, global or
credential bucket lock. This keeps timestamps in mutation order when requests
queue on a lock. The additional regression test polls requests into pending lock
acquisition, updates the held bucket's timestamp, then checks that completion does
not regress it and charges exactly one token at zero refill. This is functional
ordering evidence, not latency, throughput or side-channel qualification.

The API scope names, legacy grants and HTTP route permissions are in `citadel-api/src/scopes.rs`. The router applies those permissions before the handler checks the credential's authorized domain. Per-operation checks can further restrict the caller.

## Default source review map

| Component | Classification and review responsibility |
|---|---|
| `citadel-api/src/main.rs` | Default production: bootstrap/configuration, credential persistence, handler dispatch and router composition. Scope mapping is in `scopes.rs` and domain authorization is in `domain_authorization.rs`. Still oversized; credential authority and crypto dispatch need separate cohesive extraction proposals. |
| `citadel-api/src/integration.rs` | Test-only HTTP coverage builds the full router and exercises real keystores. Includes the scoped-access and rate-accounting tests. |
| `citadel-api/src/credential_management.rs` | Creation, listing, revocation, caller identity and delegation policy. Review with the credential store and revocation authority. |
| `citadel-api/src/request_limits.rs` | Default production: HTTP resource limits described above. |
| `citadel-api/src/credential_admission.rs` | Default production: bounded per-credential active counts and cancellation-safe RAII permits. Authentication owns identity and guard lifetime; see `REQUEST_LIMITS.md`. |
| `citadel-api/src/rate_limiter.rs` | Default production: rate configuration, IP/global/credential token buckets, capacity limits and budget-preserving idle cleanup. The 160-line production block moved unchanged except parent-private visibility. No credential authentication, router assembly or storage access. |
| `citadel-api/src/resource_policy.rs` | Optional native file profile. Review policy file ownership, current revision, effective resource names, ancestor denial and retained audit decisions. The startup observation depends on the operator retaining the current policy. [Operator profile](RESOURCE_POLICY.md) |
| `examples/verify_public_key.go` | Offline verification of versioned public-key responses against caller-selected identity, format and integrity metadata. Authentication of the service and transport remains a deployment responsibility. [Public-key export](PUBLIC_KEY_INTEGRITY.md) |
| `citadel-api/src/collections.rs`, `key_versions.rs` | Default production: resource hierarchy/bindings, pagination, primary/version state and revision-bound rotation. Review authorization together with store boundaries. |
| `citadel-api/src/device_root.rs`, `device_enrollment.rs` | Compiled by default, runtime-selected custody/enrollment. Configuration validation remains in default review even when the device profile is inactive. |
| `citadel-api/src/hash_apikey.rs` | Separate default package binary; credential preparation utility, not an HTTP route. |
| `citadel-keystore/src/keystore.rs`, `types.rs` | Default production: key material lifecycle, version history, mutation locking, unwrap and crypto dispatch. Review `lifecycle.rs` for revocation, destruction and expiry policy, and `wrapping_migration.rs` for rewrapping keys and changing their wrapping parent. |
| Keystore storage, replay, revocations, audit and audit witness modules | Default production: durability and deny authority boundaries. Audit is not transactional; ordinary restore does not establish rollback resistance. |
| Keystore policy, threat, graph, hierarchy, inventory, doctor, migration, rekey and backup modules | Default compiled library surface. Review reachable API/CLI paths and public library methods separately; compiled does not mean every method is called by the API. |
| Keystore root/device providers | Default compiled configuration and provider contracts; Linux implementations and runtime choices extend scope. Software/file custody is exportable. Physical evidence is separate. |
| `citadel-envelope` | Default dependency: provider dispatch, hybrid envelope/record formats, KDF, AEAD and stream-v3. Optional providers below do not remove default crypto from review. |
| `citadel-core`, `citadel-signer` | Default dependencies: policy/threat primitives and ML-DSA/assertion surface. ML-DSA is included by default; it is not excluded merely because PQ assurance is incomplete. |
| `citadel-cli`, `citadel-ffi` | Separate workspace products, outside the API normal dependency tree. Required for CLI/SDK/release claims; not covered by this API-only execution receipt. |
| Tests, examples, gauntlet, fuzz and scripts | Supporting verification/integration artifacts; not automatically shipped API code. Their presence alone is not evidence that a test executed or a feature is supported. |

## Optional and platform classifications

| Switch or surface | Actual boundary and remaining qualification |
|---|---|
| API `kem-records` | Optional Linux API module plus envelope `record-aead`; includes X-Wing/client dependencies. Runtime binding configuration also gates routes. Not exercised here. |
| API and CLI `slh-signing` | Optional software signing with pure SHA2-128s, two admitted workers and independent signature verification. This provider has no independent audit recorded here. [Profile](SLH_DSA_SOFTWARE.md) |
| Native external custody | Optional OpenBao Transit integration. Review identity, credential replacement, certificate trust, outage handling and external key continuity separately from the native record algorithms. [Operator guide](EXTERNAL_KMS_PROVIDER.md) |
| API `hqc-records` | Enables `kem-records` and envelope `experimental-hqc-records`; record inspector is Linux and non-FIPS gated. Experimental qualification remains separate. |
| API/envelope `mlkem-native` | Optional native provider; native crate is excluded from workspace membership but reachable as an optional dependency. Separate provider/build qualification required. |
| API/envelope `fips` | Optional AWS-LC FIPS forwarding/backend graph; incompatible native-provider combination is compile-gated. A feature name is not regulatory qualification of the whole product. |
| `redis-backend` | Optional keystore Redis implementation forwarded by API/CLI. Redis configuration and distributed evidence are separate from default file/single-writer tests. |
| Linux custody approval and rekey fencing | OS-gated, not Cargo opt-in. Included in a Linux default review even though the native Windows run does not compile those implementations. |
| Device-root, external helpers, retained authority, file root | Runtime configuration boundaries. Default compilation includes relevant configuration/error handling; actual helper/hardware/service behavior requires its own receipt. |
| Envelope `legacy-stream-v2`, `legacy-envelope-v1` | Explicit compatibility features, absent from this default execution. Preserve independent historical-format evidence. |
| Envelope `kat`, `bench`, `ringer`, `aws-lc-comparison`, `timing-diagnostics` | Optional verification/comparison surfaces. Not enabled here; historical timing item stays open and no timing investigation runs in this session. |
| Envelope `std`, `record-aead`, `experimental-hqc-records` | Explicit manifest features; review consumers and feature unification for each release profile. `record-aead` can be enabled by the API optional graph. |

The accompanying machine-readable inventory (refreshed in
`../runs/credential-admission-inventory.json`) records workspace manifests and all
their feature definitions, source file hashes and the default API normal dependency
tree. A source-file inventory intentionally includes tests and gated files; it is
not a claim that every listed file is compiled. Review all profiles against their
own Cargo feature graph and platform before making a release claim.

## Domain authorization extraction and lifecycle diagnostics

`citadel-api/src/domain_authorization.rs` owns `Operation`, the domain resolution
and authorization helper, and the global-admin gate. It imports only parent-private
context/types and response utilities. Production bodies moved unchanged apart
from parent-private visibility. Authentication, credential control-plane rules,
coarse scopes, list filtering, endpoint-specific checks and router assembly remain
with callers. This helper alone does not establish complete resource IAM or G41
conditional policy/inheritance. Existing API regressions cover actual router role,
domain, credential and lifecycle behavior after the extraction.

G48 diagnostics now report FAIL when an active key references an unavailable
lifecycle policy, retaining counts for known expired and rotation-due keys.
Registering the referenced policy restores evaluation. Unassigned keys remain
allowed and are explicitly outside the PASS statement's policy coverage; inactive
keys remain excluded. This changes diagnostic reporting only, not operation
authorization, persistence or rotation scheduling. Policy registration is still
process-local. See `../runs/domain-review-receipt.json` and the refreshed
`../runs/domain-review-inventory.json` for source hashes and bounded verification.

## Current engineering evidence

Scheduled native key rotation persists the request, rechecks the issuer when due,
and reconciles on a service restart. This applies to a single writer and one
scheduled rotation. See [Scheduled rotation](SCHEDULED_ROTATION.md).

The offline native dependency query identifies exact direct child key versions,
including disabled versions that retain material. Run it against each restored
backup as well as the live store before assessing retirement. See
[Native dependencies](NATIVE_DEPENDENCIES.md).

A second service opening the same file store previously appended audit records
before its writer lease failed. The service now obtains the lease before
keystore bootstrap. A forced restart and concurrent replay rehearsal covers the
repair. See [File store recovery](FILE_STATE_RECOVERY.md).

Historical ML-DSA-65 public-key export has separate Rust and Go CIRCL verifiers.
The SQLite customer-key integration checks both historical and rotated objects
after restart and revocation. See [Native algorithms](NATIVE_ALGORITHMS.md)
and [Application integration](../INTEGRATION_GUIDE.md).

## Remaining work

The Stage 1 register covers 60 requirements. These results apply only to the
named profiles. Continue the integrated lifecycle, policy, distributed store,
algorithm and qualification work in the register. Physical hardware custody,
independent-host/operator recovery, load/soak, historical timing qualification,
external security review and certification each require their own evidence.
