# Staged migration of live project KEKs

Current implementation and deployment status is recorded in the
[upgrade register](UPGRADE_STATUS.md). The [invoice recovery rehearsal](hqc/INVOICE_REHEARSAL.md)
combines provider outages, project migration, restored credentials, signing
identities and complete service restart. This document retains the detailed
protocol and command boundary for its workflow.


The experimental Linux `hqc-records` API can prepare a project KEK replacement,
pause for two custodians to authorize each provider ciphertext, and verify the
replacement before installing it. This extends the existing live KEK conversion
to destinations that require ciphertext leases.

Fence all API instances, scheduled jobs and other writers to the source store
before preparation. Keep that fence through commit. The API holds a shared advisory `live-kek-migration.lock` in
`CITADEL_DATA_DIR` throughout service lifetime. Migration commands require its
exclusive lock and refuse to run while a participating API or another migration
command uses the store. An API also refuses startup during migration. The fence
covers external writers and older processes that do not use this lock. Use the ordinary service identity, root-key source, revocation state
and recovery witnesses. Retain a trusted offline snapshot.

Set `CITADEL_KEK_BINDINGS` to the destination manifest. For a provider-pair change,
set `CITADEL_KEK_PREVIOUS_BINDINGS` to the source manifest. Both manifests cover
the same project KEKs. For stores enrolled in custody approval, both commands
use the existing `migrate` approval proposal and its exact manifest bytes.

```sh
citadel-api --prepare-live-kek PROJECT_KEK_ID /operator/stages/project-kek.json
# Obtain and publish the independently reviewed leases for every returned version.
citadel-api --commit-live-kek PROJECT_KEK_ID /operator/stages/project-kek.json
```

Preparation leaves the live key unchanged and publishes an encrypted candidate
with owner-only permissions. It writes and syncs a temporary file, links it under
the final name without replacing an existing file, then syncs the directory.
A partial temporary file cannot become the final candidate. Repeating preparation
with an existing candidate returns the same targets after checking source
freshness. If the source changed, select a new candidate path and prepare and
review that revision. The old candidate remains evidence.

The JSON receipt names the project KEK, domain, SHA-256 of the complete source
metadata, and a pair of provider version/ciphertext digests for every surviving
KEK version. Independently verify the intended tenant, project key, source
snapshot and destination. Use the request-bound approval workflow to authorize
each version, with operation `live-kek-migrate`, object ID equal to the project
KEK ID, revision equal to its historical version and `source_sha256` from the
receipt. Each request needs the actual independently enrolled witness IDs and
both provider targets. The fixture deployment identifier is disposable test data.
Production uses its independently enrolled deployment identifier.

Commit checks that the source still matches its preparation. It recovers the
source and candidate for every surviving version, compares the inner domain
ciphertext exactly, and unwraps the candidate through the ordinary domain key
path. Both providers must authorize the candidate. For a provider-pair change,
the source providers must also authorize their source ciphertexts. All metadata,
version numbers, public keys, lifecycle state and destroyed markers must match
the source. A failed check leaves the live key unchanged. The storage backend
installs the complete project KEK with its ordinary atomic file replacement only
after all versions pass. The source fence is necessary throughout this check and
replacement.

After commit, retrying the exact candidate verifies destination access again.
It does not need the previous pair. A revoked or destroyed project KEK cannot be
committed or retried. Reopen the API with the destination manifest, then verify
exact reads of records under every historical project KEK version and fresh
writes. Keep the destination policy independently retained when restoring older
stores. Continue to retain the source providers and all backup dependencies
until retirement inventory and a fresh restore qualify their removal.

## Functional rehearsal

Run on a disposable Linux host as root with the freshly built API, provider,
ML-DSA custodian and request-signing executable.

```sh
sudo env PYTHONDONTWRITEBYTECODE=1 python3 citadel-kem/hqc/staged_live_kek.py \
  /path/to/citadel-api /path/to/citadel-kem \
  /path/to/citadel-custodian /path/to/citadel-release-request
```

The fixture generates a root/domain/project/record hierarchy, two project KEK
versions and exact-message records. It uses real X-Wing and HQC release providers
and two separate local custodian UIDs. It verifies missing and partial approval,
request-bound publication, stale source rejection, altered candidate rejection,
process exits, retries, exact reads after API and provider restarts, lease
withdrawal, a second staged conversion to a different provider pair, denial when
either source or destination authorization is missing, destination-only retries,
exact reads after the source pair is disabled, credential revocation and project
KEK revocation. It also authenticates a dual record's component hashes through an
already protected live project KEK, exercises local and external custody approvals,
rejects missing hierarchy leases and witness outage, and verifies exact reads only
after the record's own leases are published. Local UIDs share
the host administrator. Independent deployment qualification remains a separate
exercise on independently administered hosts.
