# Changelog

All notable changes to Citadel are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); dates are UTC.

## [Unreleased]

- Added self-only native-key permission inspection with live credential and inherited policy checks, signed workload scope intersection and recorded functional controls.
- Add bounded read-only operator reconciliation of authenticated native snapshots, declared retained archives, import parent versions and existing provider inventory. See docs/OPERATOR_DEPENDENCY_INVENTORY.md.

- Add Read-authorized native signing-budget inventory and opt-in ring reporting, separating observed metadata from authenticated retained charges/ceilings without consuming a reservation. See docs/SIGNING_BUDGET_INVENTORY.md.

- Extend opt-in resumable native provisioning to immutable software signing purposes with the existing operation status contract and explicit unsupported-profile rejection. Qualification pending; see docs/GENERAL_KEY_CREATION.md.

- Native key creation now resumes both supported record suites and all four HMAC digest choices after caller loss or interruption. Existing default-suite archives remain readable. [Retry and recovery](docs/GENERAL_KEY_CREATION.md)
- PostgreSQL catalog schema 3 records delivery leases and acknowledgements in the retained generation. Run the explicit catalog initializer during upgrade. [Migration and recovery](docs/POSTGRES_CATALOG.md)
- A configured independent file checkpoint preserves bounded native signing usage across stale key restores. [Signing budgets](docs/MLDSA_POLICY_ACCOUNTING.md)
- Operators can build an isolated software dependency profile while preserving the historical FIPS-feature lock. [Dependency profiles](docs/DEPENDENCY_PROFILES.md)

- Corrected CNA request contracts and added provisioned functional contract checks, including traceable coverage of the default fuzz campaign's warning operations. [Scope and replay](docs/CONTRACT_FIXTURES.md)
- Add operator-owned startup signing policies and no-clobber CLI initialization, with strict bounded loading shared by API and CLI; missing assigned definitions continue to deny signing. See docs/OPERATOR_SIGNING_POLICIES.md.

- Native assertion issuance checks the selected signing version under the rotation lock. Historical verification uses the eligible version named in the assertion. [Signing versions](docs/CNA_VERSION_SEMANTICS.md)
- An optional OpenBao Transit connection supports external software custody of the master wrapping key and an administrator verification endpoint. [External custody](docs/EXTERNAL_KMS_PROVIDER.md)
- .NET applications can exchange native stored-record blobs with Python over HTTPS. [Reference client](examples/dotnet/README.md)

### Added
- Opt-in pure SLH-DSA-SHA2-128s software message signing with bounded worker admission, versioned public export and independent functional controls; see [profile and limits](docs/SLH_DSA_SOFTWARE.md).

- Added explicitly selected RSA3072/OAEP-SHA256 plus AES256-KWP transport for existing approved software KEM seed imports, with pinned Tink/OpenSSL interoperability controls. HPKE remains default; Google wire/API compatibility and new native import targets are not claimed. [Customer import profile](citadel-kem/CUSTOMER_KEY_IMPORT.md)

- Integrated offline external-master rotation, signed clean-guest recovery, Linux device-root custody, guarded customer key import and distributed credential authority improvements. The release record links each operating procedure, functional results and outstanding qualification limits. [December 9 upgrade record](docs/releases/2026-12-09.md)

- The [December 8 documentation edition](docs/releases/2026-12-08.md) replaces the earlier deployment, integration and migration instructions. It covers provider health, cold recovery, fresh release grants and separate deployment profiles.
- The operator probe checks ownership and permissions on its manifest. The cold rehearsal verifies which executable each guest actually runs. The persistence test checks that it started the service answering its requests.
- The FIPS-feature health response reports module identity and operating mode and distinguishes those observations from deployment validation.

### Fixed

- On a missing distributed credential lookup, authentication reopens the current snapshot once under the publisher lock. Persistent absence continues to deny the request. [Functional checks](docs/CREDENTIAL_REVOCATION_LATENCY.md)

- The Windows validation script now waits on its Cargo process directly, drains both output streams concurrently and checks the exit code before parsing generated credentials.

### Added

- Added opt-in logical primary/cold-fallback admission for named native software workload handles, with exact-ring allowlists and pinned-policy failure checks. Physical residency and generic native API controls remain separate. [Location policy](docs/LOCATION_POLICY.md)

- Added the software secp256k1/SHA-256 digest-signing profile with low-S DER signatures, SPKI export, native lifecycle controls, and published-vector/OpenSSL checks. The profile does not claim HSM custody or post-quantum security. [ECDSA signing](docs/ECDSA_SIGNING.md)

- The optional experimental HQC profile adds staged live project-key conversion, request-bound release receipts and a provider-link certificate rollover rehearsal. Linux root-key creation now synchronizes the containing directory. [Upgrade register](citadel-kem/UPGRADE_STATUS.md)

- Added experimental Linux v2 tenant records with X-Wing key wrapping, domain-scoped reads and writes, and operator-pinned provider versions. [Integration guide](citadel-kem/TENANT_RECORDS.md)
- Added an opt-in Linux KEM service for X-Wing, ML-KEM-768 and ML-KEM-1024. A local workload can fetch a versioned public key and request decapsulation. An operator can disable that version. [Implementation and tests in PR #27](https://github.com/mrcord77/citadel-v3/pull/27)

- Added a separately retained witness for guarded provider versions, verified v1/v2 migration, resumable SQLite batches and inventory-checked provider retirement. [Operating guide](citadel-kem/GUARDED_RECOVERY.md)

### Security

- Updated the Rust workspace lockfile from `serde_json` 1.0.150 to 1.0.157 to address two parsing advisories. [Dependency review](SUPPLY_CHAIN.md)

### Changed
- Documentation and metadata accuracy pass: corrected repository links, the
  Docker/source quick-start instructions, the AWS-LC FIPS module version
  claim (aligned to the pinned, CMVP-validated `3.1.0` build across all
  docs and one stale test assertion), and the AGPL commercial-license
  wording. Reconciled `VALIDATION_MATRIX.md` and `COMPLIANCE_MATRIX.md`,
  which had not been updated since the initial commit, with current status.

## [0.2.0] — 2026-08-06 (beta)

### Added

- Second envelope suite, `0xA4`: P-384 (FIPS 186-5) + ML-KEM-1024 (FIPS 203,
  NIST category 5), CNSA 2.0-aligned. `0xA3` (X25519 + ML-KEM-768, category 3)
  remains the default. Suite selection is self-describing on the wire —
  no negotiation, so no downgrade path.
- Optional `fips` build feature: routes envelope operations through the
  AWS-LC cryptographic library, pinned to a CMVP-validated FIPS module
  build (AWS-LC-FIPS 3.1.0, certificates #5298/#5314). Does not make
  Citadel itself a FIPS-validated product — see `SECURITY_MATURITY.md`.
- Machine-checked proof (CryptoVerif) that the hybrid combiner keeps the
  derived key secret as long as either component KEM remains secure, for
  both suites, independently adversarially reviewed.
- ML-KEM ACVP known-answer-test coverage now passing (60/60) against the
  production provider, cross-checked byte-for-byte against a second,
  independent ML-KEM implementation.
- Constant-time evaluation (dudect) of the shipped envelope paths; see
  `TIMING.md` for the full results and known limitations.
- Fuzzing coverage of the wire-format parser, the full decryption path,
  the seal/open round trip, and the FFI free path.
- `citadel-signer` crate: ML-DSA-65 signing service.
- `citadel-ffi` crate: C ABI plus Python/Java/C bindings.

### Changed
- ML-KEM provider switched from an abandoned PQClean-based chain to
  RustCrypto's `ml-kem` (currently pinned at `0.3.2`) after the former's
  upstream advisory. See `PROVIDER_DECISION_LOG.md` and
  `PROVIDER_BAKEOFF_2026.md` for the evaluation.
- Dual-licensed under AGPL-3.0-or-later plus a separate commercial license;
  added an AGPL section 7 additional permission covering the optional
  `fips` build's AWS-LC/OpenSSL-license linkage — see `LICENSE-EXCEPTION`.

### Security
- Adversarial testing of the envelope on both backends: the malleability
  sweep rejects every tampered input with zero accepted forgeries and zero
  panics; 200,000 seals produce distinct nonces; cross-suite envelopes are
  rejected. Independently re-run end to end by a separate automated review
  gate.
- No independent third-party security audit has been performed. See
  `SECURITY.md` for the current audit status and disclosure process.

## [0.1.0] — 2026-07-09

### Added

- Initial public release: hybrid post-quantum envelope encryption
  (X25519 + ML-KEM-768 + AES-256-GCM) behind a REST API.
- `citadel-envelope`: hybrid KEM + wire format core.
- `citadel-keystore`: four-level key hierarchy (Root → Domain → KEK → DEK),
  threat-adaptive rotation policies, replay protection, integrity-chained
  audit log.
- `citadel-api`: HTTP server, scoped API-key auth, rate limiting,
  real-time dashboard.
- `citadel-cli`: command-line interface.
- NIST ACVP known-answer vectors for ML-KEM-768.
