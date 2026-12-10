# PostgreSQL replay coordination

The optional `postgres-backend` feature adds a PostgreSQL adapter to the managed-message decrypt path. Two API processes using the same database and replay namespace share atomic replay claims. The key metadata, credential table, resource catalog, schedules and audit log continue using their configured adapters. Each file data directory permits one API writer.

Build the feature and explicitly initialize a new database before service startup.

```sh
cargo build --locked -p citadel-api --features postgres-backend
export CITADEL_POSTGRES_URL='host=/var/run/postgresql user=citadel dbname=citadel'
export CITADEL_POSTGRES_REPLAY_NAMESPACE='deployment-unique-stable-name'
target/debug/citadel-api --init-postgres-replay
export CITADEL_REPLAY_STORE=postgres
target/debug/citadel-api
```

Normal service startup validates the existing schema without creating it. Initialization retries validate existing state. Missing tables, unsupported versions and unavailable databases refuse startup. The initialization command creates schema version 1 under `citadel_state` in one transaction guarded by a database advisory lock. It enrolls a persistent random authority identity for the configured namespace. Runtime never substitutes an empty local replay store.

This adapter enrolls newly provisioned local key stores. The first API startup durably writes `postgres-replay-binding.json`, containing the namespace hash and database authority identity. Existing unbound key stores and existing `replay.json` files refuse automatic enrollment. Migration of historical file or Redis claims requires a separately qualified transfer operation. Retain this binding in backups and when preparing a replica from a stopped store. Restart refuses a changed namespace or an initialized replacement database with a different authority. Running operations also verify the enrolled database identity before claiming or releasing.

Initialization requires a database role allowed to create the schema and tables. A runtime role needs `USAGE` on `citadel_state`, `SELECT` on `schema_version` and `replay_namespaces`, and `SELECT`, `INSERT`, `UPDATE`, `DELETE` on `replay_claims`. An enrolled retained-checkpoint namespace additionally needs column-level `UPDATE(checkpoint_revision, checkpoint_token)` on `replay_namespaces`. The runtime role does not need permission to update `checkpoint_id` or alter the schema. Use separate deployment credentials for these roles. Database credentials belong in the service environment or its secret injection mechanism. Service errors omit the connection string and database password.

Connections currently accept Unix sockets and literal loopback IP addresses. Remote TLS and cross-host operation require a separately qualified connector. This profile is suitable for local process coordination tests. The adapter uses the maintained pinned Rust `postgres` 0.19.15 client. A worker executes its synchronous API so that existing callers inside Tokio can use the synchronous ReplayStore interface. Each operation creates a connection. Connection, statement and lock timeouts bound their respective phases. A caller receives a failure after an eight-second database-operation deadline even when the database remains suspended with open sockets. Each adapter permits at most eight outstanding workers and immediately denies excess calls. A timed-out worker retains its permit until its operation ends. [Postgres client](https://docs.rs/postgres/0.19.15/postgres/)

A late successful claim after the caller's timeout remains retained. The caller already received a failure and receives no plaintext from the discarded result. A retry can therefore encounter a replay denial even if the earlier caller received no plaintext. This preserves one-use safety at the cost of availability under an uncertain database outcome. A delayed release includes its original ownership token and cannot remove a newer claim. The database-suspension rehearsal records the response deadline, worker bound, reclaimed workers and late retained claims.

A database transaction removes up to 128 expired claims in the current namespace and atomically inserts or replaces an expired claim. The database clock determines expiry. A primary key on namespace and replay digest makes concurrent winners exclusive. `synchronous_commit` is enabled for every connection and a successful claim is returned after commit. A failed or uncertain commit denies the decrypt. Retained claims contain the hashed namespace, replay digest, random owner token and expiry. The adapter stores no message plaintext or encryption private key. [PostgreSQL INSERT concurrency semantics](https://www.postgresql.org/docs/current/sql-insert.html)

Managed-message decryption retains its 24-hour replay TTL. Once the retention interval expires, a claim may be reused. A failed decryption releases only the exact owner token issued by that attempt. An expired attempt cannot delete a newer claim. Direct library callers that need release use `claim_owned` and `release_owned`. The legacy `release(key)` call returns an error for this adapter because it lacks an ownership receipt. Existing file, memory and Redis adapters retain their existing trait behavior through additive default methods.

The namespace and database are part of the deployment's retained replay authority. The local binding detects namespace changes and replacement authorities. Without the optional independently retained checkpoint below, restoring an older database that retains the same authority identity can still lose later claims. Preserve database recovery history with the corresponding key material and independently retain authority required by the deployment. This adapter qualifies shared replay only. Transactional key metadata, credential authority, durable outbox, distributed schedules and key-state fencing remain separate A4 work.

## Independently retained replay checkpoint

Unenrolled namespaces in a schema-v2 database retain the original SELECT-only grants on `replay_namespaces`. Replay transactions take a shared database advisory fence while explicit enrollment takes its exclusive counterpart. A running updated adapter finishes its transaction before an enrollment marker publishes, then cached unconfigured adapters refuse further claims for that namespace.

An opted-in software deployment can refuse an older complete replay-database restore by retaining its namespace generation independently. Create a protected directory outside the database backup and replica data directories, and set its absolute path before explicit initialization.

```sh
install -d -m 700 /retained/citadel-replay
export CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR=/retained/citadel-replay
target/debug/citadel-api --init-postgres-replay
```

For each namespace, initialization stores a checkpoint identity in the database and writes a separately retained file named with the SHA-256 namespace hash. The file contains a public namespace hash, public authority identity, random checkpoint identity, generation and random history token. It contains no credential, ciphertext, message plaintext or encryption private key. Retain the directory and its lock files independently. Every replica must use the same actual directory and files, with the tested locking and durability semantics. Per-replica copies do not provide a shared authority.

The explicit initialization migrates replay schema version 1 to version 2 atomically when the checkpoint is configured. Existing schema-v1 deployments continue operating without opt-in. An older executable refuses schema version 2, so stop replicas and retain a consistent database backup before the migration. Initialization retry validates the existing enrollment. Normal startup cannot create or replace a checkpoint. A missing, wrong-identity or unavailable enrolled checkpoint refuses startup and claims. An enrolled namespace also refuses cached or newly started adapters without checkpoint configuration. A previously enrolled local marker records the validated checkpoint directory during its upgrade and later refuses a different directory.

A per-namespace file lock spans each replay transaction and its retained publication. Actual claim insertion, expiry cleanup and owner-qualified release increment a database generation and generate a new random history token in the same transaction as the claim changes. The worker commits the database, then synchronizes the checkpoint before returning a successful claim or release. Restoring a lower database generation, or a different history token at the retained generation, refuses claims. This is a local rollback detector for software-controlled replay history. It does not authenticate arbitrary privileged SQL edits, detect same-generation claim deletion performed outside the adapter, or replace the independent retention of its checkpoint files.

A failed or uncertain checkpoint publication can leave an unacknowledged database claim. The decrypt receives no plaintext. Once checkpoint storage recovers, an exact retry reconciles the committed generation and returns replay denial for that already-used message. It never returns the discarded claim as a fresh successful claim. An owner-qualified release whose database delete committed before a publication failure can be retried using that original owner receipt. Reconciliation then retains the removal, and another claim can succeed. Expired old owner receipts continue to have no effect on a newer claim. A late worker after its eight-second caller deadline may finish its commit and publication. Its result is discarded, while its retained claim prevents subsequent success.

The checkpoint lock waits at most two seconds. A busy or unavailable lock denies the attempt. The existing eight-worker and eight-second deadline limits remain in effect. Protected namespaces serialize replay mutations under this shared lock. Their capacity is 10,000 stored claim rows per namespace. Initialization refuses a larger existing set. At capacity, an existing live replay remains denied, and a new claim fails closed. Each claim operation can remove up to 128 expired rows before reserving its slot. Expiry uses the database clock and the existing TTL rules. The file has a fixed-size bounded record, and checkpoint files remain after all claims expire.

These checks protect replay claims. Resource catalog checkpoints, outbox leases/acknowledgements, native key state and credential transactions keep their separately documented scope. A trusted checkpoint copied backward together with the database defeats rollback protection. The local Linux filesystem and two-process rehearsal establish the measured scope. Independent hosts, distributed filesystems, physical storage power loss and database clock rollback require additional qualification.

Run the replay rehearsal with `--retained-checkpoint` for migration, an acknowledged message followed by an actual whole database restore, schema-v1 pre-enrollment restore, missing checkpoint/configuration, failed publication and exact retry, owner-qualified release recovery, namespace isolation, capacity limits, a restricted runtime role, and the original two-process winner and outage checks. The JSON receipt records every outcome and the database dump checksums. The unprotected run remains available by omitting that option.

Run the disposable functional rehearsal with Docker and a local `postgres:16-alpine` image.

```sh
cargo build --locked -p citadel-keystore --features postgres-backend --example postgres_replay_probe
python3 scripts/security/postgres_replay_recovery.py \
  target/debug/citadel-api target/debug/examples/postgres_replay_probe \
  --output postgres-replay-receipt.json
```

The rehearsal creates and removes its own database container. It verifies explicit initialization, initialization retries, two API processes competing for one message, exact plaintext, failed-attempt release, database outage, recovery, database restart, API process kill/restart, missing history refusal and schema-version refusal. The separate probe verifies expiry, stale-owner fencing, namespace isolation and operation inside Tokio. Receipts retain binary and database-image hashes and actual response counts. These tests run on one host and exercise process and container restart.

The metadata recovery harness also accepts `--retained-checkpoint --retained-replay-checkpoint` together to qualify both authorities on its disposable shared PostgreSQL deployment. That profile exercises one-use message decryption and denial under the restricted metadata runtime role before its catalog and restore checks.
