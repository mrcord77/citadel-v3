# Citadel Production Deployment Guide

## Optional Linux KEM service

To use X-Wing for application records, provision an operator-owned binding manifest and enable the Linux API feature. [Tenant record deployment](citadel-kem/TENANT_RECORDS.md#enroll-the-workload)

Deploy one Unix socket and service identity boundary for each workload trust domain. Each process serves one key version and checks the caller's numeric UID. Keep the credential file private, reserve lifecycle-directory writes for the operator, and retain the current disable state independently of seed backups. A stale lifecycle directory can grant access again after a restore. See the [provisioning and disable procedure](citadel-kem/README.md).

For rollback-resistant X-Wing recovery, enroll a fresh guarded version and retain the witness independently of provider backups. [Deployment sign-off and replay commands](citadel-kem/GUARDED_RECOVERY.md#deployment-sign-off)

## Linux local-pilot custody profile

This hardened single-host profile removes the root wrapping
key from environment variables. It is the supported zero-budget pilot
path; it does **not** claim HSM, TPM, non-exportability, FIPS validation, or
independent review.

The provider accepts exactly one 32-byte raw file. It opens with `O_NOFOLLOW`,
requires a regular file owned by the effective service user with owner-read
permission and no group/world permissions (`0400` or `0600`), requires one hard link,
checks the parent directory, and fails closed on length, ownership, permissions,
or symlink errors. Keep the provider file on the Ubuntu filesystem (for example
`/var/lib/citadel`), not on `/mnt/c`.

```bash
cd /path/to/citadel_v3
bash scripts/linux_root_custody_preflight.sh

install -d -m 0700 "$HOME/.local/share/citadel-custody"
cargo run -p citadel-keystore --bin citadel-root-key -- \
  init "$HOME/.local/share/citadel-custody/root.key"
cargo run -p citadel-keystore --bin citadel-root-key -- \
  check "$HOME/.local/share/citadel-custody/root.key"

export CITADEL_PROFILE=local-pilot
export CITADEL_ROOT_KEY_FILE="$HOME/.local/share/citadel-custody/root.key"
export CITADEL_ENV=pilot
export CITADEL_REPLAY_STORE=file

cargo run -p citadel-api --bin hash-apikey -- --generate
export CITADEL_API_KEY_HASH=<HASH value from the command>
cargo run -p citadel-api
```

Local-pilot startup rejects `CITADEL_MASTER_KEY`, `CITADEL_API_KEY`,
`CITADEL_ALLOW_PLAINTEXT_KEYS`, `CITADEL_ALLOW_FLAT_DEKS`, and
`CITADEL_ENV=development`. The replay store must be `file` or `redis`.

### Recovery and rotation boundary

- Back up the **root provider file separately**, offline, with owner-only access.
  Metadata backups intentionally do not contain it.
- A metadata backup can be verified/restored only with the same provider key;
  tests prove a different provider fails authentication.
- Logical Citadel root keys can rotate normally while remaining wrapped by this
  provider. Replacing the provider file itself is **not an online rotation**:
  existing `enc:` material and backups become unreadable. Provider-key rewrap is
  not implemented in this packet, so retain the old provider and never replace
  it in place.
- The key is exportable and enters zeroizing process memory. A host/root process
compromise can obtain it. Use an external KMS/HSM provider for a higher-assurance
  deployment when budget and integration authority are available.
- Linux `O_NOFOLLOW` protects the final path component; the configured parent
  path must therefore also be administrator-controlled. The provider checks its
  immediate parent, but does not claim kernel-enforced resolution beneath a
  pre-opened directory descriptor.

---

## What Changed (Tier 1 Security Hardening)

Three security gaps closed in this release:

| Gap | Before | After |
|-----|--------|-------|
| **TLS** | Plaintext HTTP, API key and encrypted data in cleartext on the wire | Caddy reverse proxy with automatic Let's Encrypt TLS |
| **Rate limiting** | None — any client could brute-force or DoS the server | Per-IP sliding window token bucket (20 rps default, 50 burst) |
| **API key storage** | Plaintext string comparison in memory | HMAC-SHA256(api_key, CITADEL_MASTER_KEY) with constant-time comparison via `subtle` |

### Why HMAC-SHA256 instead of Argon2?

API keys are high-entropy random strings (not passwords). Password hashing algorithms like Argon2/bcrypt are designed to slow down brute-force attacks on **low-entropy** inputs. For a 256-bit random API key, HMAC-SHA256 with a server-side secret (`CITADEL_MASTER_KEY`) is the correct choice — it is what Stripe, GitHub, and AWS use. The server-side key means the hash cannot be cracked offline even if the hash store is leaked. Constant-time comparison via `subtle::ConstantTimeEq` prevents timing side-channels.

**Important:** The hash is HMAC-SHA256, not bare SHA-256. You must use the `hash-apikey` binary (which reads `CITADEL_MASTER_KEY`) — not `sha256sum` or any other tool.

---

## Quick Start (Local Dev)

**Development mode requires both variables set explicitly.** The API startup rejects
unset `CITADEL_ENV` with a fatal error — this prevents accidental memory-replay deployments.

```bash
# Development: no master key required, memory replay permitted
CITADEL_ENV=development \
CITADEL_ALLOW_PLAINTEXT_KEYS=1 \
CITADEL_SEED_DEMO=true \
cargo run -p citadel-api
```

The plaintext API key (`CITADEL_API_KEY=dev-secret`) is still supported in development
for convenience. In production, always use `CITADEL_API_KEY_HASH` (see Production section).

---

## Production Deployment

### Required variables

Your service will not start without all four of these:

| Variable | Required | How to set |
|----------|----------|------------|
| `CITADEL_MASTER_KEY` | **YES** | `export CITADEL_MASTER_KEY=$(openssl rand -hex 32)` |
| `CITADEL_API_KEY_HASH` | **YES** | Generate with `hash-apikey` binary (step 1 below) |
| `CITADEL_REPLAY_STORE` | **YES** (non-dev) | `file` (single node) or `redis` (multi-node) |
| `CITADEL_ENV` | **YES** | `production` — or `development` with `CITADEL_ALLOW_PLAINTEXT_KEYS=1` |

> **Order matters:** generate `CITADEL_MASTER_KEY` first. All other steps depend on it.

---

### 1. Generate a Master Key and API Key

```bash
# Step 1a — Generate master key (REQUIRED first — hash-apikey needs it)
export CITADEL_MASTER_KEY=$(openssl rand -hex 32)

# Step 1b — Generate a random API key and its HMAC-SHA256 hash in one step:
CITADEL_MASTER_KEY=$CITADEL_MASTER_KEY cargo run --bin hash-apikey -- --generate

# Output:
#   Generated API key (save this — it cannot be recovered):
#     a1b2c3d4e5f6...  (64 hex chars)
#   HMAC-SHA256 hash (set as CITADEL_API_KEY_HASH):
#     9f86d08...        (64 hex chars)

export CITADEL_API_KEY_HASH=<hash from above>
```

Or hash an existing key (must use `hash-apikey` — not sha256sum):

```bash
CITADEL_MASTER_KEY=$CITADEL_MASTER_KEY cargo run --bin hash-apikey -- "your-existing-api-key"
```

Save the plaintext key for clients. Set the **hash** as `CITADEL_API_KEY_HASH`.

### 2. Configure TLS with Caddy

Edit `Caddyfile` for your environment:

**Option A — Real domain with Let's Encrypt (recommended):**
```
citadel.yourdomain.com {
    reverse_proxy citadel:8443
    header {
        Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        -Server
    }
}
```

**Option B — Self-signed cert for internal/staging:**
```
:443 {
    tls internal
    reverse_proxy citadel:8443
    # ... same headers ...
}
```

### 3. Launch

```bash
# Required — generate master key if not already done:
export CITADEL_MASTER_KEY=$(openssl rand -hex 32)

# Set from step 1:
export CITADEL_API_KEY_HASH="9f86d081884c..."

# Optional:
export CITADEL_DOMAIN="citadel.yourdomain.com"
export CITADEL_LOG_FORMAT=json

# The production compose (deploy/docker/docker-compose.yml) includes:
#   CITADEL_ENV: production
#   CITADEL_REPLAY_STORE: redis
#   CITADEL_MASTER_KEY: ${CITADEL_MASTER_KEY:?required}
# Pass CITADEL_MASTER_KEY via environment or Docker Secrets.
docker compose -f deploy/docker/docker-compose.yml up -d
```

> **Redis replay:** The provided image is built with `--features redis-backend`.

### Replay Protection & Restart Behavior

This is a critical operational concern — choose your replay backend knowing what happens on restart:

| Backend | `CITADEL_REPLAY_STORE` | Persists across restart? | Replay window on restart | Use for |
|---------|----------------------|--------------------------|--------------------------|---------|
| Memory | *(unset + dev mode)* | **No** | Up to TTL (24h default) | Development only |
| File | `file` | **Yes** | None | Single-node production |
| Redis | `redis` | While Redis retains the claim | Depends on persistence and failover | Shared replay service |

> **Memory backend restart risk:** If the API restarts, all nonces seen before the restart are forgotten. An attacker who captured a ciphertext can replay it within the TTL window. This is acceptable in development. **Never use memory replay in production.**

> **File backend restart safety:** Nonces are claimed atomically and written to `CITADEL_DATA_DIR/replay.json` on every successful claim(). A restart reloads the file. TTL-expired entries are purged on load. Single-node only — not safe if multiple API instances share the same data directory.

> **Redis backend:** API instances can contend for a claim in one Redis database. Credential revocation and audit-chain ownership use separate state. The supplied Kubernetes deployment runs one API replica and replaces it during updates, which introduces downtime. Run only one API writer per data volume. The doctor init container accepts advisory exit code 2 for a fresh store and stops on failures.

Before supporting concurrent API replicas, credential mutations need shared, consistent state, and auditing needs a coordinated writer or separately identified per-instance chains. Acceptance should include revoking a credential on one replica and observing rejection on every other replica immediately after acknowledgement, including during rolling replacement.

Dashboard: `https://citadel.yourdomain.com`
API: `https://citadel.yourdomain.com/api/status`

### 4. Verify

**End-to-end smoke test (recommended):**
```bash
# One command proves: health → auth rejection → encrypt → decrypt → replay rejection
./scripts/smoke-test.sh --dev                              # development mode
./scripts/smoke-test.sh --prod --key <your-api-key>       # production mode
./scripts/smoke-test.sh --api https://citadel.example.com --key <key>  # remote
```

```bash
# Health check (no auth required)
curl -k https://localhost/health

# Run deployment health check (validates environment config)
# NOTE: doctor validates environment configuration only — not live API runtime.
# It reads env vars from the process environment, not the running service.
# Use the health endpoint above to verify the API is actually responding.
citadel doctor   # or: docker compose exec citadel citadel doctor

# Authenticated API call
curl -k https://localhost/api/status \
  -H "Authorization: Bearer your-plaintext-key"

# Rate limit test (should get 429 after burst)
for i in $(seq 1 60); do
  curl -s -o /dev/null -w "%{http_code}\n" \
    -k https://localhost/api/status \
    -H "Authorization: Bearer your-plaintext-key"
done
```

---

## Configuration Reference

| Variable | Default | Description |
|----------|---------|-------------|
| `CITADEL_PORT` | `8443` | Internal listen port |
| `CITADEL_DATA_DIR` | `./citadel-data` | Key material and audit log directory |

> **Data path per deployment type:**
> - **Docker container:** `/data` (Dockerfile creates and chowns this path)
> - **Native binary / systemd:** `/var/lib/citadel/data` (set in citadel.service)
> - **Local dev (cargo):** `./citadel-data` (default, relative to working directory)
>
> These are different deployment targets — the difference is intentional, not a bug.
| `CITADEL_API_KEY_HASH` | — | HMAC-SHA256 hex hash of API key using CITADEL_MASTER_KEY (production) |
| `CITADEL_API_KEY` | — | Plaintext API key (dev only, hashed at startup) |
| `CITADEL_SEED_DEMO` | `false` | Seed demo keys on first run |
| `CITADEL_LOG_FORMAT` | `pretty` | `json` for structured logging, `pretty` for dev |
| `CITADEL_RATE_LIMIT_RPS` | `20` | Requests per second per IP |
| `CITADEL_RATE_LIMIT_BURST` | `50` | Burst capacity per IP |
| `CITADEL_DOMAIN` | — | Domain for Caddy TLS (production only) |

---

## Rate Limiting Behavior

The rate limiter uses a per-IP sliding window token bucket:

- Each IP starts with `BURST` tokens
- Tokens replenish at `RPS` per second
- When tokens are exhausted, requests get `429 Too Many Requests` with `Retry-After: 1`
- Rate limit violations are automatically recorded as `RapidAccessPattern` threat events
- Stale buckets are cleaned up every 60 seconds

The rate limiter runs in-memory (no Redis needed). For multi-instance deployments behind a load balancer, each instance maintains its own counters — effective per-IP rate is `RPS × instance_count`.

---

## Structured Logging

With `CITADEL_LOG_FORMAT=json`, output looks like:

```json
{"timestamp":"2026-02-12T10:30:00Z","level":"INFO","target":"citadel_api","message":"starting Citadel API Server v0.1.0","port":8443,"rate_rps":20.0,"rate_burst":50}
{"timestamp":"2026-02-12T10:30:01Z","level":"WARN","target":"citadel_api","message":"rate limit exceeded","ip":"192.168.1.50","path":"/api/keys"}
{"timestamp":"2026-02-12T10:30:01Z","level":"WARN","target":"citadel_api","message":"invalid API key","ip":"10.0.0.5","path":"/api/status"}
```

Feed this into ELK, Datadog, CloudWatch, or any JSON log aggregator.

---

## Architecture (Production)

```
Internet
    │
    ▼
┌──────────────┐
│   Caddy       │  :443 (TLS termination)
│   (reverse    │  :80  (→ redirect to HTTPS)
│    proxy)     │
└──────┬───────┘
       │ plaintext HTTP (internal Docker network only)
       ▼
┌──────────────┐
│  Citadel API  │  :8443 (not exposed to host)
│  ┌──────────┐ │
│  │ Rate     │ │  Per-IP token bucket
│  │ Limiter  │ │
│  ├──────────┤ │
│  │ Auth     │ │  HMAC-SHA256(key, MASTER_KEY) + constant-time compare
│  │ (hashed) │ │
│  ├──────────┤ │
│  │ Keystore │ │  Hybrid PQ encryption engine
│  └──────────┘ │
└──────────────┘
       │
       ▼
  citadel-data/    (volume: keys + audit log)
```

---

## Migration from Pre-Hardening

If you have an existing deployment with `CITADEL_API_KEY`:

1. Your existing setup **still works** — `CITADEL_API_KEY` is supported but deprecated
2. Generate the hash: `CITADEL_MASTER_KEY=<key> cargo run --bin hash-apikey -- "your-current-key"`
3. Set `CITADEL_API_KEY_HASH` to the output
4. Remove `CITADEL_API_KEY` from your environment
5. Switch to `docker-compose-production.yml` when ready for TLS

Set `CITADEL_DOMAIN` to the public hostname for Caddy. The default hostname is
`localhost`, which uses Caddy's local CA. The TLS Compose file publishes ports
80 and 443 and keeps the API on the internal Compose network.

When upgrading an existing ephemeral Redis replay store, quiesce decryption
and preserve all live claims and their remaining TTLs before switching stores,
or keep decryption paused for the full replay TTL. Enabling persistence on a
new volume cannot recover claims from the previous process. The Kubernetes
manifest requires a provisioned `ReadWriteOnce` volume. Both Redis manifests
use synchronous append-only persistence and reject writes at the memory limit.

No key material migration is needed — the data directory is unchanged.

---

## What's Next (Tier 2)

After Tier 1 is deployed, the next priorities are:

1. **Multiple API keys with scopes** — per-client keys with permissions (read-only, encrypt-only, admin)
2. **Backup/recovery procedures** — documented key material backup with encryption-at-rest
3. **Key export/import** — portable key bundles for server migration
---

## API Key Management (Operational Limitations)

### Current state
Citadel V3 supports a single bootstrap admin key per deployment.
The key is configured via CITADEL_API_KEY_HASH and stored in api-keys.json.

### What is not yet proven
- **Key rotation:** No tested rotation strategy for API keys
- **Multi-tenant isolation:** Scoped permissions exist in the data model but
  are not enforced at the route level (admin scope covers all routes)
- **Second key creation:** api-keys.json supports multiple keys but the
  validation harness only tests with a single key

### Recommended pre-production steps
1. Implement and test API key rotation (generate new key, update hash, verify old key rejected)
2. Define scope enforcement rules per route
3. Test multi-key scenarios before production deployment

### Timing-sensitive host profile

Citadel's fixed-server-key remote timing classes pass the current statistical
screen, but local/co-resident key-value timing independence is not established.
Deployments whose threat model includes a hostile local tenant should use a
dedicated host, prevent untrusted co-resident execution, and disable CPU
frequency boost using the host's supported controls. The WSL validation host
does not prove those production host controls. Do not claim physical
side-channel resistance or universally constant execution.

### Restoring a key backup

Stop the API and other key writers before restoring. Run `citadel backup restore
<path> --overwrite --dry-run` against the intended destination to check for
conflicts. Restore compares the backup with the existing records before writing.
It rejects a snapshot that would reactivate a revoked or destroyed key. If the
destination is empty or has itself been rolled back, reconcile the snapshot with
independently retained revocations before serving requests.

### FileReplayStore growth

The file backend rewrites the live replay claims to an atomic snapshot on each
successful claim or release. Expired entries are omitted from the next write.
Snapshot size and write cost grow with the number of claims inside the TTL.
Use Redis for shared replay protection across API instances.


### Sharing API credential revocations

Set `CITADEL_API_KEYS_PATH` on each API process to the same already provisioned
`api-keys.json`. Use a private, durable filesystem with coherent reads, atomic
replacement, directory fsync and cross-process file locks. Keep the adjacent
`.lock` file at its stable path. Provision the credential file from the existing
single writer with writers stopped, then restart all instances with this setting.
A missing shared file prevents bootstrap. Each protected request reads the
current authority. A revocation response follows the durable write. Requests
already authorized before that response may finish.

This configuration shares API credentials only. Keep separate data directories
for the two-process test and retain the single-writer deployment for managed keys,
audit and replay state. Independent copies or asynchronously replicated volumes
do not provide this consistency guarantee.


### Recovering managed keys after the data volume is lost

On Linux, provision two private, durable directories outside the API data tree.
Set `CITADEL_REVOCATION_DIR` to the journal directory and `CITADEL_CHECKPOINT_DIR`
to an independently retained location. The checkpoint holds the deployment ID, authorized journal digests, and durably accepted key revocation requests. Use distinct recovery and retention policies. Restoring
both from the same old snapshot defeats freshness detection. Both locations
require coherent file locking, atomic rename, durable fsync and access limited
to the service and trusted recovery operators.

With writers stopped and the latest known-good key inventory mounted, run
`citadel backup init-revocations` once. This imports existing revoked and
destroyed key IDs. Preserve both directories across disasters. Configure the
same pair on the service and offline CLI before restarting. The first use binds
the local key store to that authority. Legacy backups can be reconciled against
this history; revocations lost before initialization need separate evidence.

Use `citadel backup create` and `citadel backup restore` normally. A protected
backup uses format 2 and carries the deployment ID under authenticated
encryption. Format 1 remains readable. Restore excludes archived records that
would reverse a terminal state. A backup made before protection was enabled
does not independently identify its authority.

Stop all service and CLI writers before upgrading the authority format. The first
new API process verifies and upgrades an existing digest-only checkpoint.
Subsequent journal updates first persist a checkpoint authorizing the previous
and proposed journal digests. The service writes the journal and then commits
its exact digest to the checkpoint. After interruption the service can reconcile
either authorized version. An unrelated digest fails verification. Preserve the
files and recover independently retained history that includes all acknowledged
denials if verification fails. Keep the latest checkpoint during stale data restores.

Global administrators can submit idempotent key revocations during a journal
outage. HTTP 202 means the checkpoint durably accepted denial for that key ID.
Poll `GET /api/v1/revocations/keys/{id}` for completion. An unavailable checkpoint
prevents acknowledgment. Until journal recovery, ordinary protected requests
and readiness fail closed. A fresh service process requires both authorities to
start. Credential revocation uses the independent shared credential store.
Local backup verification checks archive integrity only.


### Disposable recovery drill on provisioned storage

The following command uses newly generated test keys, stops its loopback service,
deletes its own original key directory, and restores on the provisioned data
filesystem. Pass existing parent directories reserved for test fixtures. The
journal and checkpoint parents must represent the actual independent retention
locations to verify that deployment assumption.

```sh
python3 scripts/security/recovery_revocation.py /path/to/citadel-api /path/to/citadel \
  --data-parent /staging/data --backup-parent /staging/backups \
  --journal-parent /staging/history --checkpoint-parent /staging/checkpoints
```

The test compares pre-loss plaintext bytes after restore and checks both terminal
keys. It removes its temporary subdirectories. It exercises directory loss,
history outage and stale history; physical volume loss, retention-policy rollback
and site failover require a drill with infrastructure operators.

### Transition an offline legacy audit log

Older writers can start an independent chain at sequence zero after restarting. Current startup verifies a continuous chain. A reported reset requires an explicit operator decision. A valid segment cannot establish what happened across the boundary or detect removal of an entire segment. Compare the boundaries against independently retained checkpoints, restart records and incident history before authorizing a transition.

Stop all writers and take a consistent, access-controlled backup of the application data, credentials, custody material and Redis replay history. Rehearse on an offline copy. Pin the full audit-file SHA-256 from that retained backup independently. Provision a private archive directory outside the data tree, preferably on separately administered durable storage. Run the Linux tool as the owner of the audit file with Python 3.11+ and the CLI from the same release as the new server.

```sh
python3 scripts/security/transition_legacy_audit.py "$OFFLINE_DATA" "$ARCHIVE_DIR" \
  --expected-sha256 "$RETAINED_DIGEST" --cli /path/to/citadel
citadel --data-dir "$OFFLINE_DATA" audit verify-chain
```

The tool accepts only complete segments that each pass Citadel's strict verifier. It durably archives the exact original bytes and a manifest with one-based inclusive line ranges and segment tail hashes under the supplied digest. It atomically replaces the offline audit file with a verified genesis event containing the archive and manifest hashes. Protect those files and retain the receipt independently. Verify both file hashes against the new marker during restore.

If interrupted before replacement, the original digest still matches and the command can be retried. After replacement, verify the new chain and receipt. A repeated command using the old digest refuses to replace the new epoch. A stopped writer and trusted storage are required through the whole operation. Start the new server on the rehearsal volume and test old credentials, scoped decryption, and a previously consumed replay token. Roll back using a consistent pre-transition backup and an explicit replay/revocation recovery procedure.

### Read July A3 ciphertexts during migration

The July image used the complete 98-byte CTD2 header in its A3 key derivation and associated data. Commit 2c010bb changed that input to the 86-byte prefix while keeping the wire identifiers. This also affects A3 envelopes inside the stored key hierarchy. A successful health check or a round trip with newly created keys cannot establish upgrade compatibility.

Build a separately tagged migration image with `docker build --build-arg LEGACY_A3_MIGRATION=true -t citadel:a3-migration .`. The default build accepts the modern A3 transcript. The migration image also verifies a historical A3 authentication tag when modern authentication fails. Both paths enforce the same recipient, context, suite and length checks. Writes use the current format. The extra authentication attempt changes failure-path work; timing and capacity qualification for this build remain outstanding.

Before using this image with real data, rehearse from a consistent backup, verify exact old plaintext with an authorized credential, test a different domain and a consumed message, then restart and open a second unread old ciphertext. Test every retained key version, wrapped parent and backup needed for recovery. Removing the migration reader requires a successful restore and representative old reads on the default build after all dependent objects have been migrated. Replay-protected messages are consumed on successful read; exercise those checks on isolated copies.
