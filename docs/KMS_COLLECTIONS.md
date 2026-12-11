# KMS resource collections

The `/api/v2/kms/tenants` API adds durable metadata for tenants, projects, locations and key rings. Each tenant ID must equal an existing active Domain key ID. Existing key IDs, envelope formats and `/api/keys` operations retain their current contracts. The `tenant_id` field makes the Domain binding explicit.

| Collection path | Item path |
|---|---|
| `/api/v2/kms/tenants` | `/api/v2/kms/tenants/{tenant}` |
| `/api/v2/kms/tenants/{tenant}/projects` | `/api/v2/kms/tenants/{tenant}/projects/{project}` |
| `/api/v2/kms/tenants/{tenant}/projects/{project}/locations` | `/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}` |
| `/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings` | `/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}` |

Collection paths accept POST and GET. Item paths accept GET and PATCH. Creation requires a pre-existing metadata parent. The tenant metadata itself binds to an active Domain key. Locations identify logical operator-selected namespaces. A location name establishes no physical residency guarantee.

## Existing keys in a ring

Append `/keys` to a key-ring item path to list or bind existing native keys. POST accepts the existing 32-character lowercase hexadecimal key ID in `id`, plus optional labels. The key must belong to that tenant's Domain and sit below the Domain in the wrapping hierarchy. A key can have one immutable ring binding. Concurrent attempts to bind the same key to two rings produce one HTTP 201 and one HTTP 409. Binding retains the existing key ID and encrypted records, and changes no cryptographic key material.

Append `/{key_id}` to the ring's `/keys` collection to GET or PATCH that binding. The response includes the normal resource fields and a `key` object containing the existing API's public key metadata. The current state, version and usage counters come from the native keystore on each request. Secret material and stored private-key versions are excluded. The binding's `revision` tracks label changes. Native key rotation changes `key.version` and preserves the binding revision, name and labels.

Key bindings use the same tenant authorization, bounded pages and optimistic label replacement as other collections. Ownership is checked against the native hierarchy on creation and each subsequent read or label patch. A missing or inconsistent native key makes the affected response fail rather than returning a partial key inventory. Root and Domain keys remain hierarchy anchors and are excluded from ring binding. The original `/api/keys` API continues to manage cryptographic generation, rotation and revocation.

Catalog format 1 is accepted on upgrade. The first ring binding publishes catalog format 2 atomically, preserving existing collection records. Startup validates every parent path, native key ID and unique ring binding. Earlier executables refuse catalog format 2. Restore an explicitly qualified earlier snapshot before an executable rollback. Catalog publication and the native keystore remain separate local metadata stores. The catalog also holds a process-lifetime file lease. Backups and restores must retain the catalog alongside native keys. Restoring an older catalog can lose later bindings; cross-store restore and rollback authority are A4 integration work.

Run the Linux scenario `python3 scripts/security/ring_key_metadata.py target/debug/citadel-api` with the matching `citadel` CLI beside the API binary to initialize disposable retained denials and verify native ownership, immutable binding, competing creates and patches, exact historical message recovery across rotation and restart, current metadata, denial of revoked or mismatched callers, and the process-lifetime catalog lease.

POST accepts `{"id":"accounts","labels":{"team":"finance"}}`. IDs are immutable, contain 1–63 lowercase ASCII letters, digits, underscores or hyphens, and start with a letter or digit. The returned `name` includes the complete hierarchy without the `/api/v2/kms/` prefix. IDs can recur under different parents because full resource names identify their scope. A repeated create returns HTTP 409.

GET on a collection returns `resources` and `next_page_token`. `page_size` defaults to 50 and accepts 1–100. Send the returned token as `page_token` on the same collection. Pages use ascending resource IDs. Concurrent additions before a consumed token may require a new listing from the beginning. Tenant listings filter the caller's allowed Domain IDs and active Domain keys. Nested listings authorize the requested tenant before returning any entries.

PATCH accepts `{"expected_revision":1,"labels":{"team":"claims"}}` and replaces the complete label map. A successful patch increments `revision`. Concurrent updates with the same expected revision produce one success and HTTP 409 for stale updates. Identity, parent, tenant and kind fields are immutable. Unknown request fields are rejected. Each resource accepts at most 32 labels, label keys obey the ID rules and values contain at most 256 UTF-8 bytes.

Reads require `read` or `admin`. Creation and patch require `manage` or `admin`. Each operation reloads the caller's active credential and its scopes and Domain restrictions from the current credential authority. Cross-tenant access is denied. Global administrators may access every registered active Domain. A revoked or destroyed Domain refuses nested operations.

Credential rollback protection follows the deployment's enrolled revocation authority. An independently retained journal and checkpoint preserve acknowledged denials across restoration of either the internal `api-keys.json` or an external credential table. A metadata catalog restore must preserve that authority arrangement. Restoring every authority file to an older snapshot also rolls back its knowledge of later revocations.

The file profile stores one versioned catalog in `resource-collections.json` under `CITADEL_DATA_DIR`. The existing service directory lease establishes the single writer. Catalog mutations serialize, write an owner-private temporary file, fsync, rename and sync the parent directory on Unix. An uncertain persistence result makes the catalog unavailable until restart reloads disk state. Startup rejects malformed catalogs, unknown schema versions, inconsistent identities and missing parents. This catalog has a 10,000-resource and 16 MiB bound. File-profile multi-host transactions remain part of A4.

Startup acquires the catalog's process-lifetime writer lease before credential bootstrap, audit initialization or keystore reconciliation. A rejected second API writer therefore cannot append events to the first writer's audit chain. The file recovery scenario verifies this ordering, concurrent managed-message claims, denial after process kill/restart, and refusal to overwrite corrupted replay or audit files. [File recovery procedure](FILE_STATE_RECOVERY.md)

Run the functional scenario against a fresh compiled API executable:

```sh
python3 scripts/security/resource_collections.py target/debug/citadel-api
```

The scenario verifies a complete hierarchy, bounded pages, wrong-tenant and wrong-scope denials, competing patches, restart identity and labels, credential revocation, and refusal to overwrite an invalid catalog. It uses disposable directories and random credentials. The supplemental [OpenAPI contract](../scripts/security/kms_collections_openapi.yaml) describes these routes independently of the legacy API contract.

## Tenant-scoped usage report

A reader can export the current native key metadata for one ring using the
[ring usage report](../examples/ring_usage_report.py). Point `CITADEL_API_URL`
at the trusted HTTPS service and set `CITADEL_API_KEY` to the scoped reader's
credential. Specify the tenant, project, location and ring followed by the
age threshold used by your monitoring system.

```sh
python3 examples/ring_usage_report.py TENANT accounts us-central1 invoices --max-age-days 90
```

The JSON includes the primary version's age, reported key usage counter,
algorithm, purpose, inactive or disabled state and any age threshold alert.
An age alert reflects the operator's specified threshold. It does not schedule
rotation. The command pages through known ring bindings and makes one authorized
version lookup per key. An inaccessible page or changed primary aborts the report.
Add `--include-rotation-schedules` on a deployment with scheduled rotation enabled to include each current schedule status and due date. A pending job at or beyond its due time raises `rotation-due`. A blocked job raises `rotation-blocked`. Completed and cancelled jobs retain their statuses. A failed schedule lookup aborts the report, so missing access cannot appear as a healthy key.

Add `--include-version-lifecycle` when the API has native version destruction enabled. The reader lists the retained versions of each ring key, follows version pagination, and reads the destruction record for each version. Each row includes the version's algorithm, purpose, disabled state and current destruction status. Pending approval raises `destruction-awaiting-approval`. An approved request whose deadline has arrived raises `destruction-due`. This flag describes the scheduled deadline. Execution requires its own authorization and dependency checks. Restored versions retain their disabled state until explicitly re-enabled. A failed lookup aborts the report.

Unbound keys and offline archives require separate inventory. Observations
span multiple requests and do not form a transactional snapshot.

The optional PostgreSQL metadata profile shares this catalog through transactions, durable idempotency receipts and a leased outbox. It requires explicit initialization and Idempotency-Key headers on mutations. Existing file catalogs require a qualified migration. See [transactional metadata](POSTGRES_CATALOG.md).
