# Citadel V3 — Security Guarantees

**Status:** Unaudited beta. These are design-level claims, not independently verified guarantees.
See [SECURITY.md](SECURITY.md) for vulnerability reporting.

---

The default envelope claims below cover the Rust A3/A4 record path. The
experimental Linux API can protect a record or project key with both X-Wing and
HQC. That configuration has its own provider, custody and witness requirements.
See the [upgrade register](citadel-kem/UPGRADE_STATUS.md). The separate Linux KEM service authorizes use of a private seed by workload UID and returns a shared secret to that workload. Its disable and recovery boundaries are documented in the [KEM threat model](THREAT_MODEL.md#local-kem-service-trust-boundary).

## What Citadel Protects

### Confidentiality of encrypted data
The confidentiality goal is to conceal the plaintext contents from a party without
the recipient secret key. CTD2 exposes a recognizable magic value, suite, and
length information. The CryptoVerif results concern secrecy of the derived key
under the assumptions of the abstract combiner model for the two supported suites.
They do not establish end-to-end secrecy of the Rust application or its host.

### Envelope integrity and sender identity
Opening an envelope authenticates its contents and bound AAD/context under the
derived AEAD key. Anyone with the public key can create a fresh valid envelope.
Applications requiring sender identity need a separately verified signature or
an authenticated sender channel. Opening through the envelope SDK alone provides
no consumption tracking. The managed message endpoint `/api/decrypt` enforces replay claims.

### Key material at rest (production mode)
The keystore chooses wrapping by parent type. A DEK under a KEK is wrapped with
the parent's hybrid public key and records the parent version needed for recovery.
ExternalMaster protects Root and Domain secret material. A logical Root is a
hierarchy authority; its rotation does not re-encrypt every Domain or rotate
ExternalMaster. An explicitly enrolled project KEK can use dual-provider
wrapping. The [root custody scope](citadel-keystore/ROOT_CUSTODY_SCOPE.md) lists
each recovery dependency.
Restoring a hierarchy requires the matching master key and required parent versions.

### Auth failure evidence
Requests reaching the API credential check with missing, malformed, or rejected
bearer credentials generate an `AuthFailed` record in `citadel-audit.jsonl`.
Requests dropped upstream or rate-limited before credential checking are outside
this event stream. Evidence survives only while the log and its trusted copies do.

### Audit continuity and persistence errors
The API validates the existing audit log and resumes its sequence/hash chain at startup.
Concurrent audit appends are serialized. A malformed or incomplete log stops startup
without rewriting evidence. A live append failure is latched and causes explicit HTTP
503 responses, including health, until storage is repaired and the process restarted.
Key metadata changes are not transactionally rolled back by an audit error; a 503 may
therefore require checking state before retrying a mutating operation. Local hash chains
need an independent checkpoint to detect complete replacement or tail deletion.

### Replay protection (scope and limits — see below)

---

## Replay Protection Guarantees

The backend guarantees below apply to managed messages. Stored records created
with the v1 record API permit repeated authorized reads. Their authenticated
data starts with a distinct binary purpose tag and binds the resolved domain,
key ID, key version, record ID and caller AAD. The application must supply its
expected record ID and maintain its own current revision. An older valid blob
for that same record can still be read while its key and credentials permit it.

### Memory backend (development only)
**Guarantee:** Replays are rejected within the configured TTL while the same process retains the claim.
**NOT guaranteed:** After process restart, nonces are forgotten. Any ciphertext captured
before a restart can be replayed within the TTL window (default 24h).  
**Clock drift:** Uses `std::time::Instant` (monotonic). Not affected by wall-clock drift.  
**Storage failure:** N/A — no storage.  
**Use for:** Development and testing only. Never production.

### File backend (single-node production)
**Guarantee:** Each successful claim is persisted before decryption proceeds. The
file and, on Unix, its parent directory are synchronized before acknowledgement.
Claims in `CITADEL_DATA_DIR/replay.json` survive restart within their TTL, assuming
storage honors those synchronization operations. There is no batching window.
Windows crash durability has not been verified by the Linux regression checks.
**Process boundary:** Each process owns a separate in-memory mirror and lock.
Sharing a snapshot path provides no cross-process coordination.
**Clock drift:** TTL uses Unix timestamps (wall clock). Significant clock drift (> minutes)
could cause premature TTL expiry. Use NTP-synchronized clocks.  
**Storage failure:** If `replay.json` cannot be written (`claim()` fails), the replay
store is fail-closed — the decryption is denied. Data integrity is preserved.  
**Use for:** Single-node production deployments.

### Redis backend (shared replay claims)
**Guarantee:** Instances using the same Redis database and key prefix contend for
one atomic claim until its TTL expires. API process restarts preserve protection
while Redis retains that claim. Redis restart, restore, or promotion preserves
protection only for claims present in the resulting dataset. The supplied Redis
manifests configure synchronous append-only writes and no eviction. Replica
promotion without loss of acknowledged claims has not been validated here.

**Storage failure:** A Redis claim error denies managed decryption. The API selects
fail-closed operation. The library's legacy boolean does not enable a fallback
that returns plaintext on Redis errors.

**Use for:** Replay coordination across clients of the same Redis dataset. See the API writer constraints below.

---

## What Citadel Does NOT Protect

### Against a compromised CITADEL_MASTER_KEY
If the master key is extracted, all stored DEK secret keys can be unwrapped.
Rotate all keys immediately if master key compromise is suspected.

### Against a compromised server process
Citadel holds decrypted DEK material in memory during key operations. A process-level
attacker with memory access can extract key material.

### Against operator misconfiguration
Citadel enforces hard startup gates. It cannot protect against:
- Using a weak or reused master key
- Restoring an older Redis dataset during the replay TTL
- Running in development mode (`CITADEL_ENV=development`) in production
- Skipping key rotation beyond policy intervals

### Against timing side-channels in external systems
The core crypto operations use constant-time comparison (via `subtle::ConstantTimeEq`).
Network timing, OS scheduling, and CPU cache effects in the surrounding system are
outside Citadel's control.

### Key lifecycle without operator action
Citadel enforces expiry policies automatically (background task every 60s). However,
rotation and rewrap require operator initiation. Keys do not self-rotate.

---

## Multi-Instance Assumptions

Redis coordinates replay claims only. API requests check the configured
credential table. Replicas using the same supported shared credential file
observe revocation on subsequent requests. Separate credential files can diverge.
Concurrent key metadata updates are serialized within one keystore process.
The file keystore and audit chain require one API writer per data volume.
Multiple API instances MUST NOT share a file replay store.
Multiple API instances sharing a load balancer: per-IP rate limiting is per-instance
(effective rate = configured RPS × instance count).

---

## Required operator actions

1. Provision the root material through the configured custody provider. Keep its separately protected recovery copy and match its owner and permissions to the service identity.
2. Configure file replay for a single process or Redis for shared replay. Preserve the current credential authority, revocation history/checkpoint and provider witness state independently of application rollback.
3. Rotate and rewrap before policy expiry and inventory all live and retained references before provider retirement.
4. Export the audit chain to separately administered retained storage and retain an independent checkpoint.
5. Test the deployed provider links and an authorized exact-content canary. Require denial for a revoked credential after recovery.

The [invoice rehearsal](citadel-kem/hqc/INVOICE_REHEARSAL.md) checks complete service
recovery with synthetic data on one physical host. Separate-site and physical
power-loss claims require their corresponding deployment evidence.

---

## Cryptographic Primitives

| Primitive | Algorithm | Standard | Version |
|-----------|-----------|----------|---------|
| KEM classical (`0xA3`) | X25519 ECDH | RFC 7748 | x25519-dalek 3.x |
| KEM classical (`0xA4`) | P-384 ECDH | NIST SP 800-186 / SEC1 | p384 =0.14.0 |
| KEM post-quantum (`0xA3`) | ML-KEM-768 | NIST FIPS 203 | ml-kem =0.3.3 |
| KEM post-quantum (`0xA4`) | ML-KEM-1024 | NIST FIPS 203 | ml-kem =0.3.3 |
| AEAD | AES-256-GCM | NIST SP 800-38D | aes-gcm 0.11 |
| KDF | HKDF-SHA256 | RFC 5869 | hkdf 0.12 |
| MAC (auth) | HMAC-SHA256 | RFC 2104 | hmac 0.12 |
| Hash | SHA-256 / SHA3-256 | FIPS 180-4 | sha2/sha3 0.10 |

### Note on ml-kem crate status

The `ml-kem` crate implements NIST FIPS 203 (ML-KEM, formerly Kyber). The crate
carries an "experimental" designation in its own documentation, meaning it has not yet
received a formal third-party security audit.

The hybrid proof assumes the surviving arm and the modeled combiner meet their
security assumptions. Shared implementation failures, including disclosure of
the derived key, fall outside that theorem.

---

## Audit Status

**Independent security audit: NOT COMPLETED.**  
This document reflects design intent and code inspection. No external party has
verified these guarantees hold in the implementation. Do not rely on these guarantees
for production deployments of sensitive data until an independent audit is complete.
