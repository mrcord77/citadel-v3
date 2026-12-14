# Native API permissions

New credentials can select `data-encrypt`, `data-decrypt`, `sign`, `asymmetric-decrypt`, `mac-sign`, `mac-verify`, `key-handle` or `outbox-deliver` independently.
All require an allowed domain unless the credential has `admin`. Existing domain,
key-state, purpose and revocation checks still apply.

| Permission | Native operations |
| --- | --- |
| data-encrypt | POST /api/keys/:id/encrypt and /api/v2/kms/keys/:id/{symmetric-encrypt,raw-encrypt} |
| data-decrypt | POST /api/decrypt and /api/v2/kms/keys/:id/{symmetric-decrypt,raw-decrypt} |
| sign | POST /api/keys/:id/sign, /api/assertions/issue and /api/v2/kms/keys/:id/{sign-digest,sign-message} |
| asymmetric-decrypt | POST /api/v2/kms/keys/:id/asymmetric-decrypt; RSA-OAEP only in its qualified software profile |
| mac-sign | POST /api/v2/kms/keys/:id/mac-sign |
| mac-verify | POST /api/v2/kms/keys/:id/mac-verify; uses secret material |
| read | Public verification, public key retrieval and metadata reads |
| manage | Key lifecycle, version state/primary, rotation/destruction requests, retention/retirement, and named metadata create/patch; does not grant cryptographic use |
| key-handle | Provision/get/use a named workload handle, subject to its explicit principal/ring/parent/location grant; does not grant direct native-key use |
| outbox-deliver | Tenant outbox claim and acknowledgement; manage/admin retain delivery access |
| encrypt | Compatibility bundle granting data-encrypt, data-decrypt and sign |
| admin | All permissions, subject to existing domain constraints |

`record-read` and `record-write` remain separate permissions for versioned record
operations. The new permissions do not grant record access, metadata reads,
credential management or key lifecycle access. Combine explicit scopes when needed.

Existing `encrypt` credentials retain their broad authority. Provision replacement
credentials with the required narrow scopes, check the application, then revoke the
old credentials through the existing credential API. Changing the server binary
does not narrow existing credentials. Older binaries do not understand the new
scope values: rollback requires compatible credential records. No stored record or
ciphertext format changes are introduced.

An operator can also apply inherited denials to named resources and retain the
policy revision across a store restore. The supported conditions and recovery
procedure are documented in [Resource policy](RESOURCE_POLICY.md). Full
resource IAM remains open. The self-only native-key [permission inspection](PERMISSION_INSPECTION.md) reports current credential, domain and inherited-policy grants. Other resource types retain their separate qualification gates.

## Bounded live permission qualification

Run `python3 scripts/security/g40_live_authorization.py /path/to/citadel-api /path/to/citadel receipt.json`. It starts disposable real processes with two independent domain hierarchies. Non-admin, single-scope manage callers perform real creation across the supported native purposes, activation, rotation, primary selection, version disable/re-enable, rotation scheduling/cancellation, destruction scheduling/separate approval/restoration/execution, retention enrollment/reference release, revocation, destruction and metadata retirement. Each corresponding other-tenant manager, read-only caller, data-only caller and revoked manager is denied, and the native key, named catalog and separately retained journal/checkpoint state is compared before and after the denied operation. Positive responses are checked against the resulting state; due destruction clears native material and prevents recovery of the original synthetic record.

The due-execution phase explicitly rebases the approved job's timestamps while the service is stopped. It tests real HTTP permission and destruction behavior after restart, not a real 24-hour wait or resistance to a privileged operator editing a clock fixture. Retention clearance applies only to the declared synthetic fixture. This is not evidence that every external copy has been removed.

The same campaign exercises create/patch at each named tenant/project/location/ring/key-binding level; wrong-domain raw-encrypt for both AES sizes; and handle provisioning/encrypt/decrypt in both directions between two actual tenants with distinct configured grants. A denied provisioning call must leave the existing native keys and bindings unchanged. Exact original synthetic invoice bytes are recovered by the authorized workload.

Credential delegation additionally requires literal grant containment. A domain-scoped credential with only admin can use its implied read permission but cannot delegate a read scope it was not explicitly granted. A scoped admin with explicit read can grant read within its own domain; foreign/global grants and foreign credential revocation are denied, and its own delegated credential stops working after revocation. Credential last-used telemetry can change during denied requests, so the test omits only that telemetry field from authority comparisons and preserves all scope/domain/revocation fields. Native/catalog/checkpoint bytes remain exact comparisons.

Key creation remains governed by manage and current domain/parent authority. Optional request idempotency does not broaden those permissions. The in-house campaign qualifies current API-key/domain boundaries. Full hierarchical resource IAM and the global policy/threat/recovery mutation matrix remain separate work. Optional resource-policy layers have their own qualification and do not change what this baseline campaign proves.

Enable the campaign inside the clean guest with `CITADEL_VM_G40=1` when running `scripts/security/clean_restore_vm.sh`. The G40 operations run against real services inside the source guest, including their own service restart. The harness's separate generic recovery boot is not a claim that every G40 fixture was recovered on another physical machine.

## Rate limiter capacity

`CITADEL_RATE_LIMIT_RPS` defaults to 20 only when absent; configured values must
be nonnegative and finite, including the derived 50x global rate.
`CITADEL_RATE_LIMIT_BURST` defaults to 50 only when absent and must be a `u32`.
Malformed values and invalid environment encoding prevent startup rather than
silently selecting defaults. Zero refill allows only the initial burst; zero burst
denies rate-limited traffic. Health checks remain exempt. Correct invalid settings
before restarting; configuration errors do not echo the supplied value.

Each process tracks at most 10,000 IP buckets and 10,000 credential buckets.
When a map is full, requests requiring a new entry receive the existing 429
response with Retry-After. Existing entries retain their token budgets; capacity
pressure never evicts them. Periodic cleanup removes entries idle
for at least five minutes only when their configured refill would restore the full
budget. Depleted zero-refill buckets remain until restart; slow-refill buckets
remain until fully replenished. This prevents cleanup from granting extra tokens. Limits reset on process restart.

This bounds map entry counts, not total service memory. The limits are per process,
not tenant quotas or distributed enforcement. Capacity exhaustion can deny new
identities until cleanup. Ingress charges IP and global budgets once before authentication. Authenticated
requests then charge only their credential budget, shared across client IPs.
Unauthenticated attempts consume ingress budgets. Denial at a later tier does not
refund earlier charges. Health checks remain exempt from rate accounting. No throughput,
load, timing or soak qualification is implied by the deterministic capacity tests.

## Concurrent request admission

Each application instance admits at most 128 non-health request handlers at once.
Admission is shared across cloned routers and occurs before audit-health checks,
rate accounting, authentication, body extraction and endpoint execution. Excess
requests receive HTTP 503 with `Retry-After: 1` and the JSON error
`request capacity exhausted`; they do not wait in an application admission queue.
The retry hint is not a promise of capacity or permission to retry a mutation
whose previous outcome is unknown. Admission rejection consumes no rate tokens.

A slot is released when the handler returns a response or its future is dropped,
including cancellation and errors. `/health` bypasses this bound but retains its
existing downstream checks. This bounds handler futures, not connections, response
body streaming, detached work or total memory. By default it does not introduce tenant
fairness, distributed admission or load/soak qualification.

## Cooperative request deadline

Admitted non-health requests have a fixed 30-second deadline starting immediately
after admission. It covers downstream middleware, authentication, body extraction
and the handler until it returns a response. Expiry drops the pending future,
releases its admission slot and returns HTTP 504 with a request ID and JSON error
`request deadline exceeded; operation outcome may be unknown`. No `Retry-After`
header is sent and the server does not retry the operation. Rate tokens already
charged are not refunded. Exact `/health` requests, including query strings,
bypass this deadline and retain their existing downstream checks.

This is a cooperative Tokio timeout: synchronous CPU/storage work that does not
yield cannot be interrupted, and detached or blocking tasks can continue. Response
body streaming and transport setup are outside this deadline. It is not a hard
wall-clock or total-resource guarantee. A timeout does not roll back changes or
prove an operation failed before committing; reconcile the operation's state
before retrying a mutation. Durable idempotency and transactional cancellation
remain separate requirements. Paused-clock tests qualify control flow only,
not real-time latency, load or soak behavior.

## Bounded request bodies

Non-health requests have a fixed 2 MiB (2,097,152-byte) body limit. After
admission, audit, rate and authentication checks, the service buffers actual
body bytes up to this limit before calling the endpoint. This applies to all
methods, including handlers that do not read a body; chunked bodies use the
same limit. Content-Length is not used as the enforcement authority. Existing
smaller endpoint limits still apply. The limit includes JSON/base64 overhead.

Excess input returns HTTP 413 with a request ID and JSON error
`request body exceeds 2097152 bytes`. Body read failures return HTTP 400 with
`request body could not be read`, without transport error details. Neither
response has Retry-After. These failures do not execute the endpoint, but rate
charges and earlier middleware effects remain. Authentication failures retain
their existing precedence. Body collection shares the cooperative request
deadline and admission slot. Exact `/health` does not collect its request body.

This keeps the existing Axum extractor ceiling explicit and extends it to
handlers that do not use a bounded extractor. It is not a total-memory bound:
transport frames, buffering overhead, decoded objects and response bodies may
consume additional memory. Request headers/connections, tenant fairness and
production load qualification remain separate work.

An operator can enable an additional shared concurrency limit for explicitly
assigned tenant credentials. See [Native API request limits](REQUEST_LIMITS.md#shared-tenant-concurrency)
for membership, denial responses and restart behavior. Authentication and
resource permissions still apply to each credential separately.

The opt-in [SLH-DSA software profile](SLH_DSA_SOFTWARE.md) uses the existing Sign permission and payload-bound, execution-time checked capability on sign-message. Manage and domain constraints still govern creation and lifecycle; Read governs public export. It adds no permission bypass and accepts neither prehash nor caller context.

The resumable native signing provisioning extension retains Manage/domain/parent and current inherited-policy checks for both creation/resume and operation status. Its immutable signing type is part of the reserved request. Selected signing policies must be present and applicable, and unsupported parameters or a feature-disabled provider are refused before reserving. The eight-profile Linux restore exercised withdrawn keys and revoked creators after an interruption. See [General key creation](GENERAL_KEY_CREATION.md#resumable-native-signing-provisioning).
