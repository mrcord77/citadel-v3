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

Initialization requires a database role allowed to create the schema and tables. A runtime role needs `USAGE` on `citadel_state`, `SELECT` on `schema_version` and `replay_namespaces`, and `SELECT`, `INSERT`, `UPDATE`, `DELETE` on `replay_claims`. Use separate deployment credentials for these roles. Database credentials belong in the service environment or its secret injection mechanism. Service errors omit the connection string and database password.

Connections currently accept Unix sockets and literal loopback IP addresses. Remote TLS and cross-host operation require a separately qualified connector. This profile is suitable for local process coordination tests. The adapter uses the maintained pinned Rust `postgres` 0.19.15 client. A worker executes its synchronous API so that existing callers inside Tokio can use the synchronous ReplayStore interface. Each operation creates a connection. Connection, statement and lock timeouts bound their respective phases. A caller receives a failure after an eight-second database-operation deadline even when the database remains suspended with open sockets. Each adapter permits at most eight outstanding workers and immediately denies excess calls. A timed-out worker retains its permit until its operation ends. [Postgres client](https://docs.rs/postgres/0.19.15/postgres/)

A late successful claim after the caller's timeout remains retained. The caller already received a failure and receives no plaintext from the discarded result. A retry can therefore encounter a replay denial even if the earlier caller received no plaintext. This preserves one-use safety at the cost of availability under an uncertain database outcome. A delayed release includes its original ownership token and cannot remove a newer claim. The database-suspension rehearsal records the response deadline, worker bound, reclaimed workers and late retained claims.

A database transaction removes up to 128 expired claims in the current namespace and atomically inserts or replaces an expired claim. The database clock determines expiry. A primary key on namespace and replay digest makes concurrent winners exclusive. `synchronous_commit` is enabled for every connection and a successful claim is returned after commit. A failed or uncertain commit denies the decrypt. Retained claims contain the hashed namespace, replay digest, random owner token and expiry. The adapter stores no message plaintext or encryption private key. [PostgreSQL INSERT concurrency semantics](https://www.postgresql.org/docs/current/sql-insert.html)

Managed-message decryption retains its 24-hour replay TTL. Once the retention interval expires, a claim may be reused. A failed decryption releases only the exact owner token issued by that attempt. An expired attempt cannot delete a newer claim. Direct library callers that need release use `claim_owned` and `release_owned`. The legacy `release(key)` call returns an error for this adapter because it lacks an ownership receipt. Existing file, memory and Redis adapters retain their existing trait behavior through additive default methods.

The namespace and database are part of the deployment's retained replay authority. The local binding detects namespace changes and replacement authorities. Restoring an older database that retains the same authority identity can still lose later claims. Preserve database recovery history with the corresponding key material and independently retain authority required by the deployment. This adapter qualifies shared replay only. Transactional key metadata, credential authority, durable outbox, distributed schedules and key-state fencing remain separate A4 work.

Run the disposable functional rehearsal with Docker and a local `postgres:16-alpine` image.

```sh
cargo build --locked -p citadel-keystore --features postgres-backend --example postgres_replay_probe
python3 scripts/security/postgres_replay_recovery.py \
  target/debug/citadel-api target/debug/examples/postgres_replay_probe \
  --output postgres-replay-receipt.json
```

The rehearsal creates and removes its own database container. It verifies explicit initialization, initialization retries, two API processes competing for one message, exact plaintext, failed-attempt release, database outage, recovery, database restart, API process kill/restart, missing history refusal and schema-version refusal. The separate probe verifies expiry, stale-owner fencing, namespace isolation and operation inside Tokio. Receipts retain binary and database-image hashes and actual response counts. These tests run on one host and exercise process and container restart.
