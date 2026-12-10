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

Initialization creates catalog schema version 1 and its tables atomically. Existing enrollment must retain its catalog, operation ledger and outbox. Missing tables, missing metadata and unsupported schema versions refuse startup and sensitive metadata operations. Initialization retries validate existing state. Historical file-catalog migration needs a separate fenced transfer and recovery procedure.

Use a privileged deployment role for initialization. In addition to the replay grants, the runtime role needs `SELECT` on `catalog_schema` and `catalog_enrollments`, `SELECT, UPDATE` on `catalogs`, `SELECT, INSERT` on `catalog_operations`, and `SELECT, INSERT, UPDATE` on `catalog_outbox`. It needs `USAGE` on `citadel_state`. The functional rehearsal uses these restricted grants for both running API replicas and verifies that the role lacks schema creation and operation-receipt deletion privileges.

## Mutations and retries

The PostgreSQL profile requires exactly one `Idempotency-Key` header on every collection create and label patch. It accepts 1–128 ASCII letters, digits, hyphens or underscores. The identity is scoped to the current principal and tenant. The request digest binds the HTTP method, resource path and canonical request body. An exact retry returns its original status and metadata result. Reusing the identity with different content returns HTTP 409. Retries still require current authorization and an active local tenant Domain. An operation receipt describes its original committed result. Read the resource separately for its current state.

Existing resource `expected_revision` checks remain required. A global catalog revision fences competing snapshots. Different concurrent mutations can receive HTTP 409 and retry with refreshed state. The original operation identity must be retained for an uncertain result. A deadline or lost connection may precede a late database commit. The receipt and outbox remain atomic with that commit, allowing an exact retry to recover its result.

`GET /api/v2/kms/tenants/{tenant}/operations/{operation}` returns the issuer's committed receipt. It requires `manage` or `admin` scope and the current tenant permission. Another principal receives no issuer receipt. A revoked issuer is denied.

The profile retains at most 10,000 operation receipts per namespace. New operations at capacity return HTTP 507. Exact retries continue to recover their receipts. The catalog retains the existing 10,000-resource and 16 MiB bounds. Each recorded response/event is limited to 1 MiB. No automatic receipt deletion or retention change is implemented.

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

This profile coordinates resource metadata and its operation/outbox state. Native key creation, primary selection, rotation, destruction and wrapping material remain in local stores. Shared file credentials and independent revocation authority retain their existing semantics. Multiple copies of a stopped key fixture establish local functional behavior. Cross-host database TLS, key-state transactions, credential transactions, database failover, stale-database rollback authority and physical storage power loss require additional work. Service liveness alone does not establish metadata database readiness. [Metadata contract](../scripts/security/kms_metadata_postgres_openapi.yaml), [replay profile](POSTGRES_REPLAY.md)
