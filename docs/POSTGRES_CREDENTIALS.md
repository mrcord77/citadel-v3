# Shared transactional credential authority (local profile)

The opt-in PostgreSQL credential profile publishes credential creation, withdrawal
and usage updates in one namespace transaction. Two API processes read the same
current credential authority. A credential created through one process can read
an existing record through the other. An acknowledged revocation denies that
credential on both. The default file profile is unchanged.

This is a bounded G45 implementation. Native key material, key lifecycle,
StateEnforcer state, audit files and provider bindings remain in their configured
local stores. Sharing credentials, resource metadata and replay claims does not
make native key generation/rotation/destruction transactional across replicas.
Do not deploy independent mutable key copies as a complete HA keystore.

## Explicit enrollment

Enrollment creates the checkpoint and its lease file. Runtime reads and writes
require that lease to exist. On Linux, advancing the checkpoint uses an atomic
file exchange that requires an existing destination. Use a filesystem supporting
`RENAME_EXCHANGE` for this profile. If the checkpoint disappears while a usage
update is in flight, the update cannot recreate it. Retain the current floor
and restore it through the normal operator recovery procedure.

Build with `postgres-backend`. Use the existing PostgreSQL replay authority and
its supported Unix socket or literal loopback connection configuration. Prepare
an existing, stopped replica with its synthetic/tested native keystore and a
credential seed file. The seed must contain a currently usable global admin;
its entries retain the existing purpose, delegation and validity restrictions.
No token is printed or recovered by enrollment. The seed stores credential
hashes and metadata, not recoverable bearer tokens.

Configure stable absolute paths. Both the journal/checkpoint authority and the
new credential floor must remain outside recoverable native data and database
backups. The floor directory must already exist, permit only its service
identity, and be shared by all replicas using tested local Linux file locks,
atomic rename and file/directory synchronization semantics.

```sh
export CITADEL_DATA_DIR=/var/lib/citadel/replica-a
export CITADEL_REPLAY_STORE=postgres
export CITADEL_POSTGRES_URL='host=/var/run/postgresql user=citadel dbname=citadel'
export CITADEL_POSTGRES_REPLAY_NAMESPACE=stable-deployment
export CITADEL_CREDENTIAL_STORE=postgres
export CITADEL_API_KEYS_PATH=/var/lib/citadel/replica-a-credentials.binding.json
export CITADEL_REVOCATION_DIR=/retained/citadel/journal
export CITADEL_CHECKPOINT_DIR=/retained/citadel/deny-checkpoint
export CITADEL_POSTGRES_CREDENTIAL_CHECKPOINT=/retained/citadel/credentials/floor.json

citadel-api --init-postgres-replay
citadel-api --init-postgres-credentials /private/prepared-credential-seed.json
citadel-api
```

Initialize retained revocation authority using the existing fenced initialization
procedure before enrolling credentials. Enrollment requires the original seed
again for an exact retry; it retains that seed's canonical digest. Repeating
initialization never replaces current credentials with the seed. A different
seed, namespace, replay authority or retained deployment is refused. Protect or
remove the seed according to your backup policy after retaining the recovery
materials; the initializer is not a bearer-token delivery mechanism.

Each replica also acquires its ordinary exclusive native-store writer lease.
Enrollment writes an immutable identity marker at `CITADEL_API_KEYS_PATH` and a
`postgres-credential-binding.json` marker inside that replica's data directory.
The initializer refuses to overwrite an ordinary credential file. Explicit
replica enrollment may change the external marker path only when its complete
DB/retained-authority identity remains the same. Normal startup cannot enroll,
bootstrap or rebind. Removing the credential/backend environment from an enrolled
data directory refuses startup; the current file-only build refuses its local marker. Historical executables
may not recognize the local marker; do not downgrade an enrolled deployment to
such executables or remove its external binding configuration.
Keep this deployment configuration with the retained enrollment material.

The initializer needs schema privileges. After initialization, runtime roles need
`USAGE` on `citadel_state`, `SELECT` on `credential_schema` and
`credential_authorities`, and `UPDATE(revision,payload)` on `credential_authorities`, in addition
to the existing replay privileges. They need no credential-row insertion,
deletion or schema creation privilege. Do not use the initialization role as the
runtime role. The local qualification checks the narrower runtime grants.

## Transaction and retained floor

Each mutation acquires the independent floor lease, reads the current namespace
row `FOR UPDATE`, validates its generation/digest and enrollment, reapplies
retained credential constraints, and rechecks the current issuer inside the same
transaction. The current scope/delegation and last-global-admin rules apply.
A snapshot replacement increments its generation and commits once. Concurrent
publishers serialize; a failed transaction does not publish a partial credential
or return its token as a success.

The lease remains held until commit and synchronization of the new generation
and canonical complete credential snapshot digest to the separately retained
floor. Reads also validate and advance this floor before returning. A stale DB
restore or same-generation scope/payload substitution refuses service rather
than authorizing an older credential state. This covers the full credential
snapshot, not only deny tombstones. Retained revocation/policy authority remains
an additional check. The floor is trusted retained state: restoring or modifying
it alongside the DB invalidates its rollback protection.

Unavailable DB, schema, enrollment, marker, lock or retained floor fails closed.
Floor locking waits at most two seconds; PostgreSQL uses the existing bounded
worker/operation timeout contract. A timeout or failed floor publication may
follow a committed transaction. It returns no successful acknowledgment. This
profile does not add idempotent lost-response credential creation: callers must
not assume a failed/uncertain create never committed. Existing idempotent revoke
handling retains its existing API semantics. Per-entry usage timestamps remain
best-effort telemetry, but any snapshot containing them is protected by the
same generation/digest. This adds DB/retained-file work to the authentication
path; production latency/capacity requires separate measurement.

## Recovery and current limits

Stop writers before taking a consistent DB backup. Retain the current DB,
namespace enrollment, external/local markers, retained deny authority and floor,
plus each native key store and its existing recovery materials. A stopped older
DB restore is deliberately unavailable if the retained floor is newer. Recover
a current backup/authority; do not erase or roll back the floor to make an old
snapshot start. No automatic merge or rollback-repair tool is implemented here.

No public credential scope-edit API is added. Qualification exercises scoped
creation/revocation and direct same-generation scope substitution; that control
is not a claim that an administrative edit endpoint exists. This profile does
not establish cross-host PostgreSQL TLS/failover, distributed filesystem locks,
physical power-loss durability, acknowledged native key-state transactions,
multiple-site HA or certification. No new cryptographic primitive or wire format
is introduced. [Catalog boundary](POSTGRES_CATALOG.md), [Replay](POSTGRES_REPLAY.md)

Run the replayable functional test on fresh disposable data:

```sh
python3 scripts/security/postgres_credentials.py --api /path/citadel-api \
  --cli /path/citadel --output /new/results
```

It uses the already available `postgres:16-alpine` image, two independent API
processes, copied native key fixtures and independent retained credential state.
It checks exact record plaintext, shared creation, concurrent publishers, scoped
delegation, revocation, restart, stale complete DB snapshots, same-generation
scope substitution, failed DB writes, removed backend configuration, missing or
contended floor, unsupported schema and DB outage. It retains every response
status and failure. Its optional native PostgreSQL chroot mode is solely for an
isolated root KVM guest using an image export with recorded provenance; this is
a real PostgreSQL server, not a mocked database response.
## Local qualification recorded December 10, 2026

Against source 6a37c29 plus this credential implementation, the final host
campaign passed 86 checks. A KVM guest using two actual API processes and a real
PostgreSQL server passed 85 checks, with the retained authorities on a separate
ext4 virtual disk. The extra host check narrowed and verified runtime UPDATE
privileges to payload/revision. API unit tests passed 149/149 and strict Clippy
passed. A fresh build without postgres-backend recovered the exact default
invoice, denied its revoked reader, and returned the same invoice to a second
reader; it also refused an enrolled data directory with the expected downgrade
diagnostic. No complete native-key transactional profile is claimed.

The first binding publication attempts failed closed before file handles were
closed before rename; those failures are retained. One delegated-creation test
fixture lacked its issuer's explicit record-read scope and was corrected. A
second KVM repeat encountered virtual-disk WRITE_ZEROES I/O errors and stalled
while the Windows host reported severe memory pressure. It is retained as an
inconclusive/failed repeat, not counted as a pass or discarded. That observation
alone does not establish its cause. The earlier passing guest and host receipts
remain separate. Do not infer physical storage power-loss durability or broad
HA readiness from these runs.

## Credential lease fencing follow-up

Credential and native checkpoints now reuse the same filesystem fencing helpers.
On Linux, a credential transaction validates that its held lease descriptor still
matches the named regular file and rereads its retained floor after database work,
including transactions whose snapshot generation did not change. Missing,
withdrawn or replaced leases refuse successful completion. Normal opens never
create a missing lease. Bounded no-follow reads reject symlinks and non-files.
Linux floor publication uses the same existing-target atomic exchange as the
native authority, and initial enrollment refuses to overwrite an existing floor.

The functional follow-up delays only creation of a new test credential inside
an actual PostgreSQL UPDATE. A trigger checks that the credential array grows,
so periodic usage writes cannot supply the delayed-mutation witness. During that
UPDATE the test withdraws the floor, withdraws its lease, or replaces the lease
inode. Every case must withhold the generated API key and return 503, record the
committed-but-unacknowledged row, recover the exact original invoice for an
existing authorized reader, and continue to deny its previously revoked reader.
It also checks temporary-file cleanup and reruns the native floor and two-API
campaigns against the shared helpers. A fresh completed workflow receipt is
required to qualify this follow-up.
