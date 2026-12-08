# Citadel V3 — Validation Matrix

**Tag:** citadel-v3-beta-001  
**Project status:** Beta-stage (see [SECURITY_MATURITY.md](SECURITY_MATURITY.md)). Alpha Freeze
and Hardened Alpha gates below are both superseded by validation work completed since —
machine-checked combiner proofs for both suites, an independent adversarial falsification
audit, ACVP vectors now passing, and the CMVP-validated FIPS backend pin. No independent
third-party audit has been performed; see [SECURITY.md](SECURITY.md#what-we-do-not-claim).

**Local deployment rehearsal, 2026-12-08.** A billing application recovered the exact submitted invoice after migration to a project key protected by X-Wing and HQC. Operators identified each provider outage. Two fresh cold-recovery sessions stopped all test services, replaced both provider kernels, restored both signing identities and exercised new approvals. Revoked credentials and disabled provider keys stayed denied. Separate Docker, Kubernetes and systemd runs checked recovery against Redis. All workloads ran on one physical host. See the [invoice acceptance criteria and replay](citadel-kem/hqc/INVOICE_REHEARSAL.md) and [deployment results](deploy/VALIDATION.md).

**Local claim review, 2026-12-03.** The Linux workspace ran 449 passing tests
with nine ignored. The permission-denied startup test also passed separately as
an unprivileged user. The live Linux HTTP harness passed 53 checks. On Windows
the API scenario portion of the PowerShell harness passed 19 checks with no
skips. These observations cover the single-writer configuration. Replica
failover, cluster rollout, and independent cryptographic review remain separate.

**Historical CI run (2026-08-06):**
[run 31141328479](https://github.com/mrcord77/citadel-v3/actions/runs/31141328479) —
**435 passed / 0 failed / 9 ignored** (default workspace test suite),
**44 passed / 0 failed / 0 ignored** (ACVP/KAT fixed vectors, `--features kat`),
**21 passed / 0 failed / 0 ignored** (volume/stress tests). The run records results for its own revision. Script checks and external
deployment properties need separate evidence.

**Baseline validation run:** 20260501_200031. Dates in the tables identify
historical observations. A passing example establishes only the behavior its
assertions actually check.

---

## Versioned KEM service

The optional v2 record integration has a separate [two-tenant functional test](scripts/security/tenant_kem_records.py). It checks exact plaintext, scope isolation, record and provider substitution, denied re-use through v1, API restart, existing A3/A4 reads, Citadel rotation and revocation, and provider disable with the other tenant still readable. The [VM harness](citadel-kem/interop/vm.sh) can run it with a separate guest kernel. This test covers the single-authority profile. The guarded recovery gate is described below.

At the PR #27 candidate `7cfa4dc`, a RustCrypto client encapsulated to public keys served by Cloudflare CIRCL. For each of X-Wing, ML-KEM-768 and ML-KEM-1024, four exchanges per environment produced matching 32-byte secrets and recovered the exact binary message. The local Linux run, a network-isolated QEMU guest on the same physical host, and a GitHub-hosted Linux runner exercised the same test. [Test driver](citadel-kem/interop/check.py) · [Hosted job and results](https://github.com/mrcord77/citadel-v3/actions/runs/47944166271/job/147065130091)

The test also checked denial for a different UID, refusal of unauthorized disable, and denial of a fresh ciphertext after operator disable and service restart. The client used published libraries independently of the service. Hosted Google API interoperability, stale-authority restore protection, production qualification and the earlier private-byte timing question remain unverified by this test. [Replay instructions](citadel-kem/README.md#reproduce-the-qualification)

The [guarded qualification](scripts/security/tenant_qualification.py) verifies exact records after interrupted migration and prevents retirement while a registered source dependency remains. The [three-boot QEMU rehearsal](citadel-kem/interop/guarded_power.sh) tests an acknowledged disable followed by a hard guest cut and rollback of the provider disk with a current witness on a separate virtual disk. The deployment host and independent human restore remain open.

## Core Cryptographic Guarantees

| Guarantee | Test Name | Crate | Status | Last Run | Limitation |
|-----------|-----------|-------|--------|----------|------------|
| X25519 + ML-KEM-768 hybrid KEM | `primitive_kat_*` | citadel-envelope | ✅ PASS | 20260501 | Self-consistency only, not ACVP vectors |
| AES-256-GCM authenticated encryption | `p006_*`, `p007_*` | citadel-envelope | ✅ PASS | 20260501 | — |
| HKDF-SHA256 key derivation | `hkdf_kat_*` | citadel-envelope | ✅ PASS | 20260501 | — |
| Wrong recipient key rejected | `roundtrip::wrong_key_fails` | citadel-envelope | ✅ PASS | historical | Single negative example. IND-CCA2 is a cryptographic security notion. |
| ML-KEM ACVP/NIST official vectors | `nist_acvp_kat`, `acvp_mlkem1024`, `production_mlkem_acvp` | citadel-envelope | ✅ PASS (60/60) | current | Superseded — see [SECURITY.md](SECURITY.md#cryptographic-provider-assurance) |

**Suite `0xA4` (P-384 + ML-KEM-1024):** added after this baseline run; not itemized row-by-row
below. Its evidence lives in `citadel-envelope/tests/wycheproof_p384_ecdh.rs`,
`proptest_a4.rs`, `v2_vector_a4.rs`, `awslc_ecdh_p384_differential.rs`, and the machine-checked
combiner proofs in `gauntlet/tier12_combiner_proof/` (CTD2 P-384 and ML-KEM-1024 arms, both
VERIFIED). See [SECURITY_GUARANTEES.md](SECURITY_GUARANTEES.md) for the full primitive table.

---

## Claim boundaries and acceptance criteria

| Claim | Evidence and scope | What would strengthen it |
|---|---|---|
| A tenant sees only its authorized inventory | `p238_scoped_key_cannot_list_other_domain` checks the complete key-ID set. `p241_scoped_admin_cannot_list_other_domain_api_keys` checks that only the local credential is visible with global, other-domain, and overlapping credentials present. | Exercise both endpoints across independently deployed API instances before extending this result to that topology. |
| API credential revocation | Live HTTP checks cover revocation on one running server and after restart. Each process owns an in-memory credential table. The deployment uses one API writer. | For active-active service, require revocation acknowledged on replica A to take effect immediately on B, and verify audit continuity under concurrent mutations and replacement. |
| Managed decryption consumes a ciphertext within the replay TTL | The HTTP restart harness checks one success and nine rejections, then checks retained claims after process termination with the file backend. The bare envelope SDK has no replay store. | For Redis HA, confirm that an acknowledged claim is still present after promotion while two API instances serve requests. A single Redis container restart tests a different condition. |
| Key recovery after revocation | With independent journal/checkpoint configured, the recovery test restores an old encrypted backup into empty storage, denies use of revoked and destroyed keys, and uses the unaffected key. Missing and stale history fail closed. | Operators must retain the checkpoint independently of the journal and key backup. A joint rollback or pre-enrollment loss needs independent evidence. |
| The hybrid design retains secrecy with one surviving arm | The checked-in CryptoVerif models and receipts concern the derived key under the modeled assumptions. CTD2 exposes a public header and length. | Trace the shipped parser and KDF inputs to the model for each suite during independent implementation review. |

## Key Hierarchy Enforcement

| Guarantee | Test Name | Crate | Status | Last Run | Limitation |
|-----------|-----------|-------|--------|----------|------------|
| DEK requires KEK parent (not Root, not Domain) | `p211_dek_under_domain_directly_is_rejected`, `p184_dek_under_root_is_rejected` | citadel-keystore | ✅ PASS | 20260502 | — |
| DEK with no parent rejected | `p063_flat_dek_requires_parent_unless_override` | citadel-keystore | ✅ PASS | 20260501 | — |
| KEK requires Domain parent (not Root) | `p211_kek_under_root_is_rejected` | citadel-keystore | ✅ PASS | 20260502 | P211 fix |
| Domain requires Root parent | `p211_domain_under_kek_is_rejected` | citadel-keystore | ✅ PASS | 20260502 | P211 fix |
| Root must have no parent | `p211_root_with_parent_is_rejected` | citadel-keystore | ✅ PASS | 20260502 | P211 fix |
| Full Root→Domain→KEK→DEK chain accepted | `p211_correct_full_hierarchy_is_accepted` | citadel-keystore | ✅ PASS | 20260502 | P211 fix |
| Root→Domain→KEK→DEK hierarchy via API | `it_encrypt_decrypt_roundtrip`, `it_concurrent_encrypt_decrypt_is_safe`, `it_replay_spam_concurrency_is_safe` | citadel-api | ✅ UPDATED | 20260502 | P213 fix — was stale Root→KEK→DEK |
| KEK under Root rejected via API | validation script step (Must-Fail) | citadel-api | ✅ UPDATED | 20260502 | P213 fix — added rejection step |
| CITADEL_ALLOW_FLAT_DEKS requires CITADEL_ENV=development | enforced in keystore.rs generate() | citadel-keystore | ✅ IMPLEMENTED | 20260502 | P214 fix |
| CITADEL_ALLOW_FLAT_DEKS override works in dev mode | `p063_flat_dek_override_flag_allows_parentless` | citadel-keystore | ✅ PASS | 20260502 | Test-only flag + CITADEL_ENV=development |

---

## Replay Protection

| Guarantee | Test Name | Script | Status | Last Run | Limitation |
|-----------|-----------|--------|--------|----------|------------|
| Replay rejected before restart | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 | — |
| Replay rejected after restart | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 | — |
| 100 concurrent replays of same blob | `it_replay_spam_concurrency_is_safe` | citadel-api | ✅ PASS | 20260502 | In-process only |
| FileReplayStore at 10,000 entries | `file_store_large_entry_count_remains_consistent` | citadel-keystore | ✅ PASS | 20260502 | ~98s runtime |
| Multi-process replay safety | `citadel_multiprocess_replay_harness.ps1` | — | ⏳ PENDING | — | FileReplayStore is single-process only |
| MemoryReplayStore eviction | `memory_store_expired_entries_evicted` | citadel-keystore | ✅ PASS | 20260501 | — |

---

## Replay Store Corruption Semantics

| Scenario | Test Name | Status | Expected Behavior |
|----------|-----------|--------|-------------------|
| Truncated replay.json | `file_store_truncated_json_returns_err` | Regression test | Initialization returns an error |
| Invalid JSON replay.json | `file_store_invalid_json_returns_err` | Regression test | Initialization returns an error |
| Missing snapshot on first startup | `file_store_distinguishes_first_start_from_path_errors` | Regression test | Starts empty. Loss of a previous snapshot is indistinguishable from first startup. |
| Non-directory path component | Same test | Regression test | Initialization returns an error |
| Permission-denied read | `file_store_denied_directory_lookup_returns_err` | Separate unprivileged Unix CI step | Initialization returns an error when the parent directory cannot be traversed |

---

## Concurrency

| Guarantee | Test Name | Status | Last Run | Limitation |
|-----------|-----------|--------|----------|------------|
| 50 concurrent encrypts to same DEK | `it_concurrent_encrypt_decrypt_is_safe` step 1 | ✅ PASS | 20260502 | In-process tokio tasks |
| Rotation under encrypt load | `it_concurrent_encrypt_decrypt_is_safe` step 2 | ✅ PASS | 20260502 | 20 tasks only |
| Inactive-key race returns clean 4xx | `it_concurrent_encrypt_decrypt_is_safe` step 3 | ✅ PASS | 20260502 | — |
| Multi-process concurrency | `citadel_multiprocess_replay_harness.ps1` | ⏳ PENDING | — | Not yet confirmed safe |

---

## API Security

| Guarantee | Test Name | Script | Status | Last Run |
|-----------|-----------|--------|--------|----------|
| No auth returns 401 | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 |
| Wrong key returns 401 | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 |
| Malformed JSON rejected | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 |
| Nonexistent key rejected | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 |
| Corrupted ciphertext rejected | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 |
| Wrong AAD rejected | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 |
| Wrong context rejected | validation script step | citadel_full_validation.ps1 | ✅ PASS | 20260501_200031 |
| Opaque error responses | `it_corrupted_blob_returns_error` | citadel-api | ✅ PASS | 20260501 |
| Error includes request_id | — | — | ✅ IMPLEMENTED | 20260502 |
| Rate limiting activates | `it_rate_limit_activates_under_spam` | citadel-api | ✅ PASS | 20260501 |
| Wrong-key spam rate limited | `it_wrong_key_spam_is_rate_limited` | citadel-api | ✅ PASS | 20260501 |
| 100x adversarial abuse storm | `citadel_abuse_harness.ps1` | — | ⏳ PENDING | — |

---

## API Key Lifecycle

| Guarantee | Test Name | Status |
|-----------|-----------|--------|
| Second API key creation | `it_api_key_lifecycle_is_correct` | ✅ PASS |
| Key revocation | `it_api_key_lifecycle_is_correct` | ✅ PASS |
| Revoked key returns 401 | `it_api_key_lifecycle_is_correct` | ✅ PASS |
| Cannot revoke last admin key | `it_api_key_lifecycle_is_correct` | ✅ PASS |
| Scoped key creation | `it_api_key_lifecycle_is_correct` | ✅ PASS |
| Scope enforcement per route | `it_scope_enforcement_blocks_insufficient_permissions` | ✅ IMPLEMENTED | 20260502 |

---

## Fail-Closed Production Gates

| Gate | Test | Status | Last Run |
|------|------|--------|----------|
| Production replay backend selection absent | `Assert-StartupRejected -NoReplayStore` | Requires exit 1 and the missing-backend diagnostic | Linux and Windows live checks, 2026-12-03 |
| Corrupt api-keys.json blocks startup | `Assert-StartupRejected` with invalid credential JSON | Requires exit 1 and the credential parse diagnostic | Linux and Windows live checks, 2026-12-03 |
| Production master key absent | `Assert-StartupRejected -NoMasterKey` | Requires exit 1 and the missing-key diagnostic | Linux and Windows live checks, 2026-12-03 |

The old harness counted any exception as success, and its first two checks threw
for either process outcome. The development-mode health check previously cited
for the third row did not exercise production startup.

---

## Audit Chain

| Guarantee | Test Name | Status |
|-----------|-----------|--------|
| Lifecycle events recorded | `audit_chain_records_lifecycle_events` | ✅ PASS |
| Hash chain is consistent | `audit_chain_records_lifecycle_events` | ✅ PASS |
| Tampering breaks chain (detectable) | `audit_chain_tamper_is_detectable` | ✅ PASS |

---

## Backup / Restore

| Guarantee | Test Name | Status |
|-----------|-----------|--------|
| Backup roundtrip with correct key | `backup_roundtrip_succeeds_with_correct_key` | ✅ PASS |
| Wrong master key fails restore | `restore_with_wrong_master_key_fails` | ✅ PASS |
| Corrupted backup fails cleanly | `restore_corrupted_backup_fails_cleanly` | ✅ PASS |
| Empty backup fails cleanly | `restore_empty_backup_fails_cleanly` | ✅ PASS |

---

## Stress / Load

| Test | Duration | Status | Last Run |
|------|----------|--------|----------|
| Volume 10k roundtrips (stress) | 121.17s | ✅ PASS | current (run 31141328479) |
| Large plaintext stress | 12.52ms | ✅ PASS | current (run 31141328479) |
| Long-run load (10 min) | 600s | ⏳ PENDING | — CI's stress job runs `security_stress` (~4.3 min total), not a dedicated 10-minute sustained-load test |

---

## Promotion Gates

| Gate | Status |
|------|--------|
| **Alpha Freeze** | ✅ PASSED (20260501_200031) |
| **Hardened Alpha** | ✅ SUPERSEDED — combiner proofs, ACVP, and the CMVP-validated FIPS pin all postdate this baseline |
| **Beta** | ✅ REACHED — adversarial suite independently re-run end to end (see [README.md](README.md#how-we-validated-and-audited-it)); no independent third-party audit |

---

## Known Limitations

- FileReplayStore is single-process only. Redis required for multi-instance.
- ML-KEM-768 uses the `ml-kem` crate (currently pinned at v0.3.3), which carries an
  "experimental" designation in its own documentation. ACVP vectors pass (see above).
- API key comparison uses `subtle::ConstantTimeEq` (see `citadel-api/src/main.rs`) — the
  HMAC-hash-equality note above is superseded.
- No independent security audit has been performed.
- Restore into an empty or rolled-back destination requires independent revocation history to establish freshness.
- **Minimum Rust version varies by crate** — see the `rust-version` field in each crate's
  `Cargo.toml` for its exact requirement; ml-kem's transitive dependencies require a
  toolchain new enough to parse the 2024 edition.

---

*Baseline generated: 2026-05-02 | Historical CI verification (run 31141328479): 2026-08-06 | citadel-v3-beta-001*
