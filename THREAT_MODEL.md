# Citadel V3 — Threat Model

**Edition:** December 8, 2026 source and deployment scope
**Status:** Unaudited. Claims here are design-level and test-validated, not independently verified.

---

## What this system is

A hybrid post-quantum encryption envelope and key management system. It wraps
plaintext using a hybrid KEM, AES-256-GCM (AEAD), and HKDF-SHA256 (KDF),
enforces a 4-level key hierarchy, and provides stateful replay protection.

The default envelope supports two wire suites selected by the suite byte:

- **`0xA3` (default, frozen):** X25519 + ML-KEM-768 — NIST PQ category 3.
- **`0xA4` (CNSA-aligned):** P-384 + ML-KEM-1024 — NIST PQ category 5. Same
  envelope codec, KDF, AEAD, and header; only the KEM provider varies. Added under
  packets 033/034 with its own KATs, formal proof, and timing characterization
  (see the corresponding sections below).

The experimental Linux provider API adds explicitly enrolled X-Wing and HQC
formats. Protecting a project key with both providers also protects descendant
records through that wrapping dependency. This feature requires hqc-records
and the HQC-enabled service. The default A3/A4 formats keep their own encoding
and provider boundary. [Implemented upgrade status](citadel-kem/UPGRADE_STATUS.md)

---

## Local KEM service trust boundary

The operator and the KEM process can access the private seed. The authorized workload receives the shared secret. Processes sharing its UID share its authority, so use separate UIDs for workloads that must be isolated. The service checks the active marker on each key operation. Disable persisted across a process restart in testing. Restoring an older active marker can reverse that decision. For v2 records, the API enforces tenant scopes and resolves the enrolled logical key before using the socket. A compromised shared API process has its workload UID's socket rights. Single-authority versions require current operator-retained state after restore. [Tenant record boundary](citadel-kem/TENANT_RECORDS.md) · [Service design](citadel-kem/README.md) · [Test evidence](VALIDATION_MATRIX.md#required-behavior-and-replay-entry-points)

Guarded versions bind the seed to a separately retained witness and require current authorization from both stores. Simultaneous rollback of the witness and provider to matching active states is outside this model. Operator custody of the witness and completeness of the backup inventory are deployment assumptions. [Guarded recovery](citadel-kem/GUARDED_RECOVERY.md)

## What Citadel V3 protects against

### Evidence by threat and operating condition

| Threat | Protection | Test |
|--------|-----------|------|
| Replay attack (same ciphertext submitted twice) | Managed decryption consumes a claim for the retention period | `it_replay_spam_concurrency_is_safe` |
| Replay attack across server restart | FileReplayStore persists nonces to disk | Live test confirmed |
| Ciphertext tampering (any bit flip) | AES-256-GCM authentication tag | `bit_flip_anywhere_fails`, `every_byte_is_authenticated` |
| Wrong key | KEM decapsulation fails — implicit rejection | `wrong_key_fails`, `wrong_key_rejected` |
| Wrong AAD (authentication context) | AEAD tag verification fails | `wrong_aad_fails`, `aad_binding_enforced` |
| Wrong context string | HKDF domain separation — different derived key | `context_isolation`, `context_binding_enforced` |
| Truncated/malformed ciphertext | Structured parsing fails safely | `truncated_fails`, `truncated_ciphertext_rejected` |
| Random garbage as ciphertext | Does not panic, returns error | `decryption_never_panics_on_garbage` |
| Key hierarchy violation (revoked parent) | Hierarchy check blocks child key access | `revoked_kek_blocks_dek_decrypt` |
| Corrupted ciphertext poisoning replay slot | Reserve before opening, release on decryption failure; release errors conservatively retain the reservation | `p089_corrupted_ciphertext_does_not_poison_replay_slot` |
| Malformed API input | Structured rejection before crypto operations | `it_malformed_json_returns_4xx` |
| Auth brute force / key spam | Rate limiter (20 rps default, configurable) | `it_rate_limit_activates_under_spam` |
| Auth failures leaving no evidence | Written to tamper-evident JSONL audit chain | `AuthFailed` in AuditAction |
| Replay store deleted mid-run | Store recreates safely, in-memory state preserved | `file_store_recreates_after_deletion` |
| Quantum attack on key exchange | ML-KEM-768 (`0xA3`) / ML-KEM-1024 (`0xA4`), NIST FIPS 203 — security holds even if the classical arm is broken | Hybrid KEM design; combiner secrecy machine-checked (see Formal verification below) |
| Attacker-varied ciphertext timing | dudect passes all attacker-controlled classes (both suites; `0xA4` P-384 remote/ciphertext class `|t|` ≤ 2.9) | `timing_sidechannel` bench suite |
| ACVP vector correctness | `0xA3`: 60/60 NIST vectors byte-identical through the RustCrypto production provider, plus a libcrux differential. `0xA4`: NIST ACVP ML-KEM-1024 + Wycheproof P-384 ECDH KATs, provenance-verified | `nist_acvp_kat`, `acvp_libcrux_kat`, `acvp_mlkem1024`, `wycheproof_p384_ecdh` |
| Cross-suite / downgrade confusion (`0xA3`↔`0xA4`) | Exact total-length + `kem_ct_len` re-check rejects a bare flip before AEAD; suite byte + recipient-key hash bound into KDF+AAD reject a length-consistent forgery | `wire_v2::p3c_cross_suite_tests`, `v2_vector_a4` |
| Corrupted classical ephemeral (X25519 / P-384) | Authentication fails; `0xA4` also SEC1-validates the P-384 point (on-curve, not-identity) before use | `corrupted_x25519_ephemeral_rejected`, `kem_p384` validation tests |
| Corrupted AEAD tag | Authentication fails | `corrupted_aead_tag_rejected` |

---

## What Citadel V3 does NOT yet claim

These are explicit non-goals or unverified properties:

### Key-material timing independence

Earlier ML-KEM-768 measurements showed a small key-value-dependent timing distribution
on the tested x86-64 host. The 0.3.3 CBD fix and its regression checks are recorded in `TIMING.md`. The isolated final-private-byte class crossed the
screen in both the RustCrypto release provider and libcrux while random-label
controls passed; an independent monotonic-clock sample corroborated a tiny
distribution effect. This is retained as a local/co-resident side-channel
limitation, not attributed to a proved root cause. Historical fixed-server-key ciphertext, tag and AAD classes passed their recorded screens. See `TIMING.md` for scope and wording.

For the `0xA4` P-384 arm, the shipped ECDH path is designed and
implemented constant-time (`p384` 0.14.0 uses `subtle` + constant-time formulas; the
shared secret is computed via the constant-time `Mul`, no `_vartime` on the path —
source-verified). The vendor does not assess generated-assembly constant-timeness, and
our well-powered dudect of the key-material class is inconclusive on the available noisy
box (straddles the noise floor; the ML-KEM positive control is detected decisively). Because
dudect is one-sided (it can reject constant-time, never prove it), the claim's ceiling is
the same independent-audit gate as the ML-KEM provider, not a timing run. The attacker-
controlled / remote P-384 class passes (`|t|` ≤ 2.9).

### Formal model scope

CryptoVerif 2.12 produced secrecy results for the A3/A4 CTD2 combiner models,
both arms, under their explicit component-KEM and random-oracle assumptions.
The files and retained receipts are in gauntlet/tier12_combiner_proof.
These are abstract models. Vectors, properties, memory tests and measurements
supply separate implementation evidence; model-to-code equivalence remains
unproved.

### Independent review

Independent security review of the implementation remains open. The internal
test and model campaigns retain their own inputs, results and assumptions.

### Root custody and host compromise

ExternalMaster protects upper hierarchy secrets with AES-256-GCM. The Linux
local-pilot profile loads it through an owner-controlled file provider; the
ordinary profile can load CITADEL_MASTER_KEY from the environment. Both retain
loaded material in software memory. The [root custody scope](citadel-keystore/ROOT_CUSTODY_SCOPE.md)
lists the actual Root, Domain and child-key recovery dependencies.
The [offline rotation procedure](citadel-keystore/OFFLINE_MASTER_ROTATION.md) covers one fenced Linux file deployment and its declared archives. Coverage of external copies depends on operator inventory. The [device-root profile](docs/DEVICE_ROOT_PROVIDER.md) delegates wrapping and credential MACs to separate PKCS#11 objects. An authorized process can request device operations and receive unwrapped child material. Physical device custody and cross-host coordinated cutover require separate qualification.

### Multi-node replay safety (without Redis)
The FileReplayStore is safe for single-node deployments. Multiple API instances
sharing a file replay store are NOT supported — race conditions can allow
replay. Multi-node replay safety requires the Redis backend
(`CITADEL_REPLAY_STORE=redis`).

### Network-level attack resistance
The encryption envelope does not establish an interactive transport session.
The optional provider link uses pinned mutual TLS and kernel-checked local UID
access. Wrong pin, retired client, wrong hostname and wrong UID controls are
tested. API transport still needs the deployment's HTTPS configuration, trusted
termination and network policy. Traffic analysis and host compromise require
their own deployment controls.

### FIPS validation
The primitives used (ML-KEM-768, AES-256-GCM, HKDF-SHA256) follow NIST
standards. Citadel itself has not undergone FIPS 140-3 validation.

An optional fips build selects the pinned AWS-LC backend for supported envelope
operations. Local tests verify module identity, active mode, entropy state and
compatible wire output. The runtime field reports module identity and mode;
validation of the installed deployment depends on its module policy and
operational environment.

ML-KEM seed expansion and ML-DSA signing remain pure Rust paths. The
[supply-chain record](SUPPLY_CHAIN.md) controls dependency pins, exceptions and
build requirements. A local FIPS-feature pass supplies evidence for that build.
Citadel has no product certification.

---

## Attacker model

### In scope

- Attacker can observe all ciphertexts in transit and at rest
- Attacker can modify ciphertexts and feed them to the decryptor
- Attacker can attempt replay of previously captured ciphertexts
- Attacker has access to a quantum computer (ML-KEM-768 provides resistance)
- Attacker can send malformed, truncated, or garbage inputs to the API
- Attacker can attempt API key brute force
- Attacker can vary ciphertext content per query (timing classes validated)

### Out of scope

- Attacker with physical access to the server (CITADEL_MASTER_KEY in memory)
- Attacker who has compromised CITADEL_MASTER_KEY (system is broken by definition)
- Local co-resident side-channel attacker (timing, cache, power) unless dedicated tenancy is used
- Attacker with root access to the deployment host

---

## Crypto primitive status

| Primitive | Algorithm | Standard | Crate | Version | Status |
|-----------|-----------|----------|-------|---------|--------|
| KEM classical (`0xA3`) | X25519 ECDH | RFC 7748 | x25519-dalek | 3.x | Stable |
| KEM classical (`0xA4`) | P-384 ECDH | NIST SP 800-186 / SEC1 | p384 | =0.14.0 | RustCrypto pure Rust; `subtle` + constant-time formulas, generated assembly not vendor-assessed; not independently audited |
| KEM post-quantum (`0xA3`) | ML-KEM-768 | NIST FIPS 203 | ml-kem | =0.3.3 | RustCrypto pure Rust; not independently audited |
| KEM post-quantum (`0xA4`) | ML-KEM-1024 | NIST FIPS 203 | ml-kem | =0.3.3 | RustCrypto pure Rust; not independently audited |
| AEAD | AES-256-GCM | NIST SP 800-38D | aes-gcm | 0.11 | Stable |
| KDF | HKDF-SHA256 | RFC 5869 | hkdf | 0.12 | Stable |
| MAC (API auth) | HMAC-SHA256 | RFC 2104 | hmac | 0.12 | Stable |
| Signing (optional) | ML-DSA-65 | NIST FIPS 204 | ml-dsa | =0.1.0-rc.9 | RustCrypto (pure Rust) |

**Hybrid security guarantee:** The formal model establishes derived-key secrecy
under the surviving-arm and KDF assumptions stated above. The implementation
still requires correct parsing, randomness, key handling and secret-independent
execution. An implementation defect affecting those shared mechanisms falls
outside the modeled one-arm compromise.

---

## Service boundary protections

| Protection | Implementation |
|-----------|---------------|
| Opaque errors | Envelope SDK open failures use one error type. HTTP authentication, authorization, rate limiting and service health have separate responses. |
| Response floor | Deadline-style minimum response time prevents timing cliff |
| Rate limiting | Three-tier (per-key, per-domain, global) with configurable thresholds |
| No raw KEM endpoint | Decapsulation is never exposed independently of the authenticated envelope |
| Audit logging | Credential-check failures and key lifecycle events are recorded in the local JSONL chain |

---

## Intended use

Citadel V3 is appropriate for:
- Hybrid PQC encryption for data at rest and in transit (within TLS)
- Key management with hierarchy, rotation, and lifecycle enforcement
- Backing a PQC migration assessment/reporting pipeline
- Internal tooling where the threat model above is acceptable

Not appropriate for (without further work):
- Regulated environments (FIPS, PCI-DSS, HIPAA) without audit
- Deployments requiring local co-resident side-channel resistance
- Multi-node deployments without Redis replay backend

---

*See [TIMING.md](TIMING.md) for the complete timing validation model.*
*See [SECURITY.md](SECURITY.md) for the security policy and disclosure process.*
*See [PROVIDER_DECISION_LOG.md](PROVIDER_DECISION_LOG.md) for ML-KEM provider history.*
