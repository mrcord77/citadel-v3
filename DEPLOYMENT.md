# Citadel deployment guide

Citadel's local deployment tests cover managed A3/A4 records, scoped credentials, durable replay, revocation, migration and recovery. The experimental Linux X-Wing/HQC path also passed separate provider VM and complete service restore rehearsals. Deployment choices must preserve the state that those tests depend on.

## Choose the deployment profile

| Profile | Custody and storage | Use |
| --- | --- | --- |
| Development | Explicit plaintext allowance, optional demo hierarchy and memory replay | Disposable local experimentation |
| Linux local-pilot | Private root wrapping-key file, file or Redis replay, one key/audit writer | Retained single-host data with software custody |
| Production templates | Environment-provided root key, API credential hash, persistent application and Redis volumes | Starting configuration for an operator-managed deployment |
| Experimental Linux provider custody | Opt-in API build, enrolled X-Wing/HQC provider versions, witnesses and two custodians | Provider-backed records or staged project-key protection |

The default Dockerfile builds the Redis-capable Rust API. Enable `hqc-records` explicitly for experimental HQC deployment and supply its provider dependencies. The compiled backend is reported in `/health`. A successful FIPS-feature test describes the tested build and module state; consult the [security scope](SECURITY.md) before making a validation claim.

For optional record-credential time windows, keep independently retained revocation and checkpoint directories available. Every reader and writer must support the conditional-policy checkpoint format once conditions are retained. Keep host clocks synchronized. [Conditional credentials and recovery](docs/CONDITIONAL_CREDENTIALS.md)

For delayed native leaf-version destruction, retain independent revocation and checkpoint directories and enable `CITADEL_ENABLE_VERSION_DESTRUCTION=1`. Obtain retention clearance before separate approval and revalidate it before explicit execution after the 24-hour minimum delay. [Version lifecycle and recovery](docs/VERSION_DESTRUCTION.md)

For one-shot scheduled key rotation on a single-writer store, enable `CITADEL_ENABLE_SCHEDULED_ROTATION=1` on the API process. Keep the host clock synchronized and retain the key metadata on restart. The service checks the scheduling credential again when the job becomes due. [Scheduling, recovery, and retry behavior](docs/SCHEDULED_ROTATION.md)

For shared local PostgreSQL resource metadata, build `postgres-backend`, explicitly initialize replay and catalog components, and set `CITADEL_REPLAY_STORE=postgres` and `CITADEL_METADATA_STORE=postgres`. Preserve both database history and local authority bindings. Each local native key directory has one writer. Historical file catalogs require a qualified migration. [Transactional metadata profile](docs/POSTGRES_CATALOG.md)

## Linux file custody

The local-pilot profile removes the root wrapping key from environment variables. The private raw file remains exportable and enters service memory. Provision it on the Linux filesystem with the service identity, retain an offline copy and keep its parent directory administrator controlled.

```bash
bash scripts/linux_root_custody_preflight.sh
install -d -m 0700 "$HOME/.local/share/citadel-custody"
cargo run --locked -p citadel-keystore --bin citadel-root-key -- \
  init "$HOME/.local/share/citadel-custody/root.key"
cargo run --locked -p citadel-keystore --bin citadel-root-key -- \
  check "$HOME/.local/share/citadel-custody/root.key"

export CITADEL_PROFILE=local-pilot
export CITADEL_ROOT_KEY_FILE="$HOME/.local/share/citadel-custody/root.key"
export CITADEL_ENV=pilot
export CITADEL_REPLAY_STORE=file
export CITADEL_DATA_DIR="$HOME/.local/share/citadel-data"
unset CITADEL_MASTER_KEY CITADEL_API_KEY CITADEL_ALLOW_PLAINTEXT_KEYS CITADEL_ALLOW_FLAT_DEKS

cargo run --locked -p citadel-api --bin hash-apikey -- --generate
# Keep KEY in the client credential store and set CITADEL_API_KEY_HASH to HASH.
cargo run --locked -p citadel-api --bin citadel-api
```

The root provider requires a regular 32-byte file owned by the effective service user, with owner-read and no group/world permissions, one hard link and an acceptable parent directory. It refuses symlinks and invalid permissions. Keep the file off Windows-mounted paths when running this Linux profile. Logical root/domain/project keys may rotate while remaining wrapped by this custody root. Replacing the custody file requires a separate migration across dependent state. [Root custody and recovery](citadel-keystore/ROOT_CUSTODY_SCOPE.md)

## Production container startup

Generate and retain the root key before generating client credentials. Use the same root key on every subsequent startup.

```bash
export CITADEL_MASTER_KEY=$(openssl rand -hex 32)
cargo run --locked -p citadel-api --bin hash-apikey -- --generate
# Save KEY securely for clients.
# Set CITADEL_API_KEY_HASH to the printed HASH value.
docker compose -f deploy/docker/docker-compose.yml up --build -d
docker compose -f deploy/docker/docker-compose.yml exec citadel citadel doctor
```

Provision secrets through the intended operator secret mechanism. The checked Compose file reads environment values, so adapting it to mounted secrets requires the matching API configuration. Keep credential material outside version control.

The production Compose project binds HTTP to loopback port 8443 and uses a persistent Redis service with AOF, synchronous fsync and no-eviction policy. The API runs with a read-only root filesystem, dropped capabilities and an application data volume. Retain both named volumes through restarts. `docker compose down -v` destroys the project's retained volumes.

For TLS, the root `docker-compose-production.yml` supplies Caddy with the root `Caddyfile`. Set the intended `CITADEL_DOMAIN` and provision DNS/certificate trust for that host. Confirm the selected Compose file's ports, secrets, network and volumes before enabling external traffic. The `deploy/docker` stack and the root TLS stack are separate configurations.

## Native service and Kubernetes

Install `citadel` and `citadel-api` at the paths in `deploy/systemd/citadel.service`, provision the service user and private data directory, and supply its environment file. The service requires Redis configuration. Its doctor preflight accepts success and normal fresh-store advisories, while configuration failures block startup. The service runs one managed-key/audit writer.

The Kubernetes deployment uses one API replica and a Recreate strategy. Fill the secret template, publish the selected image and apply the Redis and API manifests. Both require persistent volumes with the semantics expected by the application. A rollout introduces downtime while its single writer is replaced.

```bash
kubectl apply -f deploy/kubernetes/secret-template.yaml
kubectl apply -f deploy/redis/replay-store.yaml
kubectl apply -f deploy/kubernetes/deployment.yaml
```

The local kind rehearsal replaced both Citadel and Redis pods while preserving their PVCs. The original record remained readable, replay remained denied and revoked identities/keys stayed denied. The API initially refused startup while Redis was unavailable, then recovered when Redis became healthy. Production storage drivers, ingress and host scheduling need their own rehearsal. [Deployment evidence](deploy/VALIDATION.md)

## Application credentials and multiple processes

`CITADEL_API_KEY_HASH` bootstraps initial administrative access. `api-keys.json` then holds multiple persisted credentials. Issue scoped, domain-restricted reader and writer credentials through `/api/auth/keys`; revoke them through the credential API. The local tests exercise independent readers/writers, another tenant, a revoked contractor and replacement credentials.

For consistent credentials across API processes, set `CITADEL_API_KEYS_PATH` to the same provisioned authority on a filesystem with coherent reads, cross-process locks, atomic replacement and directory fsync. Keep the adjacent lock file stable. A protected request reads the current credential authority; already-authorized work may finish after a revoke response.

To preserve credential denials across a restore of either the internal `api-keys.json` or an external credential file, configure `CITADEL_REVOCATION_DIR` and an independently retained `CITADEL_CHECKPOINT_DIR`, then enroll with `citadel backup init-revocations`. Every replica using an external credential file must use the same retained authority. Use one credential table per revocation deployment. Citadel consults the checkpoint during authentication and retains the credential ID there before acknowledging revocation. On upgrade, startup also retains inactive credentials already present in the selected table. A stale credential file can omit a newly issued key, so keep a current backup to recover availability as well. Credential administrators are checked again under the credential writer lock. A storage partition can delay a request on a hard-mounted filesystem. Bound client waits and resolve ambiguous revocation responses through the idempotent revocation endpoint after reconnecting.

The retained credential endpoint requires configured, enrolled independent state. A deployment using only its local credential file keeps its existing file-based revocation behavior. Rolling back that file and all independent denial state together can restore old authorization. Preserve current checkpoint state separately from the restored data.

Shared credentials and Redis replay coordinate those pieces only. Retain one writer per managed-key/audit data volume. The supplied Kubernetes manifest deliberately uses one API replica. Independent or asynchronously replicated copies of the credential file cannot establish the tested acknowledgement guarantee.

The [three-VM rehearsal](docs/DISTRIBUTED_CREDENTIAL_AUTHORITY.md) exercises the actual stored-record API against a separate credential authority and checkpoint, with a network disconnect, restart and stale restore.

## Replay, revocation and retained state

| State | Operator requirement |
| --- | --- |
| Managed keys and audit | Retain the data volume and one coordinated writer |
| Root custody | Back up the root file or environment-provided wrapping secret separately |
| API credentials | Retain the current credential authority and its stable lock path; preserve its current independent checkpoint across authority restores |
| Replay claims | Preserve live claims and their remaining TTL across backend changes |
| Managed-key revocation | Retain independent journal and checkpoint directories |
| Provider disable | Retain the current provider witness independently of stale primary backups |
| Custodian approval | Retain separate signing identities, reviewed requests and signed receipts |

Set `CITADEL_REVOCATION_DIR` and `CITADEL_CHECKPOINT_DIR` to private, durable locations outside the API data volume, then initialize with `citadel backup init-revocations`. Once acknowledged, terminal key states must survive restoration of older metadata. The revocation implementation can retain an accepted operation during a journal outage and finish it after recovery. Preserve the operation ID and inspect the recorded result. Missing or rolled-back retained authorities must block serving. [Revocation and recovery guarantees](REPLAY_TRUST_BOUNDARIES.md)

The memory replay store loses claims on process restart and belongs to development. The file backend atomically rewrites the current snapshot on claims/releases and grows with the live TTL window. Redis supports claims shared by API processes, and its failover safety depends on the actual storage and retention configuration. Read the [replay guarantees](REPLAY_STORE_GUARANTEES.md).

## Experimental provider deployment

Provision a separate service identity, provider version and Unix socket for each trust boundary. The provider checks the local caller's numeric UID. For remote deployment, use the pinned mutual-TLS links and perform client/server certificate rollover with the documented fence. Keep primary material, witness state and custodian permissions under their intended independent operators.

A binding manifest enrolls the version and socket, with an HQC endpoint when dual custody is selected. Set `CITADEL_KEM_BINDINGS` for provider-backed records, `CITADEL_KEK_BINDINGS` for project wrapping keys and the previous binding when moving an existing protected project. [Provisioning](citadel-kem/README.md) | [Tenant records](citadel-kem/TENANT_RECORDS.md) | [Staged project migration](citadel-kem/STAGED_LIVE_KEK.md)

An approved operation can require two providers and both custodian grants. If either is unavailable, the application must withhold plaintext. Capacity and availability planning must account for this dependency.

## Monitor service and real reads

`/health` reports API status, compiled backend and configured revocation-history availability. `citadel doctor` checks configuration and storage from its own process environment. Authenticated JSON metrics are served at `/api/metrics`. A Prometheus setup needs an authenticated JSON adapter/exporter.

Operators can use `scripts/ops/provider_health.py` with the same manifest and UID as the API. It reports each version's public-key reachability and enrollment match through the configured link. Run it for every configured binding manifest. [Operator instructions](scripts/ops/README.md)

Maintain an authorized canary record with known content. Read it through the actual application credential and compare every recovered byte. That verifies the record's leases, hierarchy, credential and decrypt path. Keep generic application error responses and use request IDs plus operator diagnostics to investigate failure.

## Recovery acceptance

Stop writers before restoring key metadata. Verify the backup and run its dry-run restore against the intended destination. Preserve the root, current credentials, managed-key revocations, replay claims and provider witnesses alongside the application data. A restore that omits current denial state can revive access.

The local invoice campaign restored all test services onto new provider kernels from synthetic backups. It recovered the exact invoice, kept revoked identities denied, preserved disabled provider state, withdrew old grants and proved the restored custodians could issue fresh approvals. The WSL orchestration kernel remained running and all machines shared one host. [Replay the invoice](citadel-kem/hqc/INVOICE_REHEARSAL.md)

Use the disposable managed-key recovery driver against reserved staging parent directories when checking independently retained state.

```sh
python3 scripts/security/recovery_revocation.py /path/to/citadel-api /path/to/citadel \
  --data-parent /staging/data --backup-parent /staging/backups \
  --journal-parent /staging/history --checkpoint-parent /staging/checkpoints
```

These paths must represent the intended retention locations. The driver deletes only its generated fixture directories. Physical-host loss, real-drive power failure, production workloads and independent human recovery require their deployment-specific evidence. The historical private-byte timing finding remains open. [Current timing status](TIMING.md) | [Migration procedures](MIGRATION.md)

## Managed symmetric keys

Managed AES requires the retained journal and checkpoint before encryption. Preserve their current state when restoring key metadata. The checkpoint holds the monotonically increasing encryption reservations and per-key lifetime limit. The default is 2^32 reservations, and `CITADEL_MANAGED_AES_DEFAULT_MAX_ENCRYPTIONS` can choose a lower positive default. A higher process default cannot raise an existing retained limit. Authorized historical decrypts remain available after quota exhaustion. [Setup and assurance scope](docs/MANAGED_SYMMETRIC.md)
