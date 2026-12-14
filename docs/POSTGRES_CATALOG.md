# Transactional resource metadata and outbox

The opt-in PostgreSQL metadata profile shares tenant, project, logical location, ring and immutable key-binding metadata through the existing `/api/v2/kms/tenants` routes. Create and label-patch operations commit the new catalog revision, their idempotency receipt and one outbox event in a single PostgreSQL transaction. Read and list operations reload shared committed metadata on every request. Native key material, lifecycle state, credentials and each replica's audit log keep their configured stores.

Use the `postgres-backend` build and the existing PostgreSQL replay authority. Initialize both components explicitly for a new metadata deployment.

```sh
cargo build --locked -p citadel-api --features postgres-backend
export CITADEL_POSTGRES_URL='host=/var/run/postgresql user=citadel dbname=citadel'
export CITADEL_POSTGRES_REPLAY_NAMESPACE='stable-deployment-name'
target/debug/citadel-api --init-postgres-replay
target/debug/citadel-api --init-postgres-catalog
export CITADEL_REPLAY_STORE=postgres
export CITADEL_METADATA_STORE=postgres
target/debug/citadel-api
```

The adapter uses the same local PostgreSQL connection policy, authority identity, eight-second operation deadline and eight-worker limit as replay. Each adapter has its own worker budget. Unix sockets and literal loopback addresses are supported. Each API retains a single-writer lease on its local data directory. Its `resource-collections.json` stores a PostgreSQL identity marker. A file-profile executable refuses this marker. A different namespace/authority or an existing historical file catalog refuses automatic enrollment. A stopped store with its bindings can be copied to a separate disposable replica for local process rehearsals.

Initialization creates catalog schema version 3 and its tables atomically. Explicit initialization upgrades version 1 with its checkpoint enrollment column and upgrades versions 1 or 2 to version 3 in the same transaction, preserving all existing rows and checkpoint identities. Version 3 fences older executables that do not advance the catalog generation on delivery changes. Earlier executables refuse schema version 3. Stop all replicas and retain a consistent database backup before the upgrade. Existing enrollment must retain its catalog, operation ledger and outbox. Missing tables, missing metadata and unsupported schema versions refuse startup and sensitive metadata operations. Initialization retries validate existing state. Historical file-catalog migration needs a separate fenced transfer and recovery procedure.

Use a privileged deployment role for initialization. In addition to the replay grants, the runtime role needs `SELECT` on `catalog_schema` and `catalog_enrollments`, `SELECT, UPDATE` on `catalogs`, `SELECT, INSERT` on `catalog_operations`, and `SELECT, INSERT, UPDATE` on `catalog_outbox`. It needs `USAGE` on `citadel_state`. The functional rehearsal uses these restricted grants for both running API replicas and verifies that the role lacks schema creation and operation-receipt deletion privileges.

## Mutations and retries

The PostgreSQL profile requires exactly one `Idempotency-Key` header on every collection create and label patch. It accepts 1–128 ASCII letters, digits, hyphens or underscores. The identity is scoped to the current principal and tenant. The request digest binds the HTTP method, resource path and canonical request body. An exact retry returns its original status and metadata result. Reusing the identity with different content returns HTTP 409. Retries still require current authorization and an active local tenant Domain. An operation receipt describes its original committed result. Read the resource separately for its current state.

Existing resource `expected_revision` checks remain required. A global catalog revision fences competing snapshots. Different concurrent mutations can receive HTTP 409 and retry with refreshed state. The original operation identity must be retained for an uncertain result. A deadline or lost connection may precede a late database commit. The receipt and outbox remain atomic with that commit, allowing an exact retry to recover its result.

`GET /api/v2/kms/tenants/{tenant}/operations/{operation}` returns the issuer's committed receipt. It requires `manage` or `admin` scope and the current tenant permission. Another principal receives no issuer receipt. A revoked issuer is denied.

The profile retains at most 10,000 operation receipts per namespace. New operations at capacity return HTTP 507. Exact retries continue to recover their receipts. The catalog retains the existing 10,000-resource and 16 MiB bounds. Each recorded response/event is limited to 1 MiB. No automatic receipt deletion or retention change is implemented.

## Separately retained catalog checkpoint

For a local rehearsal that must detect restoring an older metadata database, configure an independently retained checkpoint before explicit catalog initialization. Its parent directory must already exist and permit only the intended service identity to change it.

```sh
install -d -m 700 /retained/citadel-catalog
export CITADEL_POSTGRES_CATALOG_CHECKPOINT=/retained/citadel-catalog/floor.json
target/debug/citadel-api --init-postgres-catalog
```

Retain the checkpoint directory and its lock file outside the database backup and each replica's recoverable data directory. All replicas for this namespace must use the same checkpoint file and a filesystem that implements the tested file-lock, atomic-rename and file/directory-sync semantics. Local Linux filesystem use is the qualification target. Distributed filesystem and independent-host semantics require deployment qualification.

Initialization records a random checkpoint identity in the database enrollment and binds the separately retained file to the replay namespace and authority. An enrolled database refuses a replica without the configured checkpoint or with a missing or different checkpoint. Normal startup cannot initialize or reenroll a namespace. Explicit initialization refuses an older catalog when its retained floor is ahead. During an upgrade, the existing local PostgreSQL marker acquires its checkpoint path only after the database and checkpoint have passed validation. A different already-bound checkpoint path requires a fenced administrative procedure.

Every protected metadata operation acquires the checkpoint lock, checks the current catalog generation and canonical SHA-256 digest, and holds that lock through its database transaction. After commit, the service synchronizes any newer generation to the retained file before returning success. An older database generation and different metadata at the retained generation are refused with HTTP 503. Equivalent JSON field ordering preserves the canonical digest. Resource maps and label maps use deterministic ordered serialization.

The lock waits for at most two seconds before returning HTTP 503. A database deadline or checkpoint publication failure may leave a committed operation whose response was unavailable. The caller retains its original operation ID. Once the checkpoint storage is writable, an exact retry validates the current database, advances the floor, and recovers that original receipt. A failed publication does not acknowledge the unretained generation. Checkpoint storage failure also refuses reads that would need to advance the floor.

Successful lease acquisition (including replacement after expiry) and a first acknowledgement now advance the global catalog generation in the same database transaction as the delivery change. The catalog row is locked before the outbox row, matching metadata publication lock order. Empty claims, denied acknowledgements and exact acknowledgement retries do not advance it. Resource revisions and operation receipts remain unchanged. Overflow rolls back the delivery transaction. As with metadata writes, protected success is returned only after checkpoint publication. Delivery activity can cause concurrent metadata mutations to refresh and retry their global snapshot.

This checkpoint detects an older complete database restore after an acknowledged catalog mutation or delivery-state change. The catalog mutation, its operation receipt and its initial outbox event share that transaction. A lower generation cannot return an old resource or claim that the lost operation was never committed. The floor records the catalog generation and digest. Same-generation deletion or alteration of operation receipts or outbox records and replay-claim rollback require their own retained authority. The delivery change extends the complete-database-restore boundary; it does not hash individual outbox rows. Existing version-2 stores retain their history, but delivery changes made before this upgrade cannot retroactively acquire a retained floor. The checkpoint is a trusted retained file. Restoring or modifying that authority alongside the database invalidates its rollback guarantee. It does not authenticate hostile filesystem administration.

Use `scripts/security/postgres_catalog_recovery.py --retained-checkpoint` for the additional local functional checks. The rehearsal retains whole database dumps before and after the acknowledged update and a pre-enrollment schema-v1 dump. It tests a full stale restore, stale migration, missing checkpoint/configuration, same-generation payload replacement, file-lock contention, failed checkpoint publication and exact retry. Run the same script without that option to check the existing unprotected PostgreSQL profile.

## Outbox delivery

`POST /api/v2/kms/tenants/{tenant}/outbox/claim` accepts `worker_id` and `lease_seconds` from 1 to 60. The worker ID follows resource identifier rules. It returns one event and a random lease token, or `{"event":null}`. Concurrent workers use PostgreSQL row locking and `SKIP LOCKED` to obtain distinct available events. A lease belongs to the authenticated principal and worker ID. Give delivery workers `outbox-deliver` scoped to their tenant. This permits claim and acknowledgement. Catalog mutation, metadata reads and operation receipt lookup require their own permissions. Existing `manage` and `admin` credentials retain delivery access.

`POST /api/v2/kms/tenants/{tenant}/outbox/{event}/ack` accepts the worker ID and lease token. The current unexpired owner can acknowledge delivery. Repeating an already committed acknowledgement with the same owner and token succeeds. Expired, replaced, cross-principal and incorrect leases are refused. Revoked credentials cannot acknowledge.

Delivery is at least once. A consumer can crash after applying an event and before acknowledging it. Expired leases allow redelivery of the same immutable event ID. Consumers need durable event-ID deduplication and must handle resource versions delivered out of order. The reference SQLite consumer commits its event receipt and metadata projection together before acknowledgement. It preserves the highest applied resource revision and rejects inconsistent reuse of an event identity or resource revision.

```sh
export CITADEL_API_TOKEN='current-authorized-credential'
python3 examples/catalog_outbox_consumer.py --url http://127.0.0.1:8000 \
  --tenant YOUR_DOMAIN_ID --worker metadata-sync --database metadata-projection.sqlite
```

The command processes one available event. A subsequent run can safely receive an event applied before an earlier acknowledgement was lost. The consumer database contains resource metadata and should receive the tenant's required access and backup controls.

## Qualification and remaining scope

Run `scripts/security/postgres_catalog_recovery.py` against the compiled executable. It provisions its own disposable database and two API processes. It verifies exact metadata through both replicas, duplicate and competing mutations, an injected outbox failure rolling back all state, lost caller response, process restart, outbox expiry/ownership, an actual idempotent SQLite consumer, tenant isolation, revoked workers, database outage/suspension, schema errors and restoration.

This profile coordinates resource metadata and its operation/outbox state. Native key creation, primary selection, rotation, destruction and wrapping material remain in local stores. Shared file credentials and independent revocation authority retain their existing semantics. Multiple copies of a stopped key fixture establish local functional behavior. Cross-host database TLS, native key-state transactions, catalog failover and physical storage power loss require additional work. The optional retained catalog checkpoint has the narrower local scope described above. Service liveness alone does not establish metadata database readiness. [Metadata contract](../scripts/security/kms_metadata_postgres_openapi.yaml), [replay profile](POSTGRES_REPLAY.md)

Schema-version-3 delivery passed a rolling writer, lease, acknowledgement and stale restore rehearsal using PostgreSQL 16. Validate fresh initialization, upgrades from versions 1 and 2 with retained stores, normal delivery, expiry/replacement, restart, acknowledgement retry, checkpoint admission and publication failure recovery before claiming G45 complete.

### Manually fenced PostgreSQL replay failover

Run `python3 scripts/security/postgres_failover.py /path/to/citadel-api fresh-receipt.json` with Docker and a PostgreSQL-enabled API. This rehearsal uses a primary, a synchronous standby, a file-backed native store, and a separately retained replay checkpoint. It waits for replay of the acknowledged WAL position, fences the primary, promotes the standby, and attaches a replacement synchronous standby before restarting the API. In two independent runs, a spent invoice stayed spent and an unused invoice decrypted exactly once. The scope is replay protection on one host with manual promotion. Catalog failover, automatic fencing, separate-host recovery and physical-media durability require their own evidence.


A separate opt-in [transactional credential authority](POSTGRES_CREDENTIALS.md) now shares credential state with its own mandatory retained floor. It does not change this catalog adapter or supply shared native key/lifecycle transactions.

## Checkpoint withdrawal fencing follow-up

The catalog now shares native and credential checkpoint filesystem guards. A
runtime open requires the existing regular lease. The held file descriptor must
still match its named inode after SQL completes. Retained floor reads are bounded
and reject symlinks on Unix. A cached read also rechecks its retained floor before
returning. Linux publication exchanges existing paths and cannot recreate a floor
withdrawn while the database mutation was in flight. Explicit initial enrollment
refuses to overwrite an existing floor.

The retained-checkpoint campaign adds a missing-lease read control and actual
in-flight PATCH controls for floor withdrawal, lease withdrawal and lease-inode
replacement. An SQL trigger delays changed test labels, excluding delivery-only
generation updates. Every interrupted publication must return 503 after exactly
one operation receipt and one outbox event commit. Returning the original retained
file and retrying the same operation ID must return the original exact response
without adding another receipt or event. The authorized invoice remains exact,
and the revoked outbox worker continues to receive 401.

The integrated rehearsal at `8540090` passed 291 catalog checks and 124
credential checks. All three in-flight catalog controls returned 503. Restoring
the authority and retrying the same operation ID recovered the exact committed
response with one receipt and one outbox event. The original invoice remained
readable to its authorized reader, and the revoked worker received 401. The
tested pull-request merge commit `c74d2a9` has the same Git tree as `8540090`.
[Catalog and credential evidence](https://github.com/mrcord77/citadel-v3/actions/runs/49319649255)
