# Citadel

Citadel is a self-hosted post-quantum encryption and key management service. Applications store encrypted records in their own databases. Citadel checks the caller, key hierarchy and record metadata before returning plaintext. **Status: beta.** The December 2026 documentation edition explains the tested deployment profiles and the remaining release gates. [Current upgrades and qualification results](docs/releases/2026-12-09.md)

Development on the Stage 1 branch includes additional key management and recovery work. [Stage 1 functionality and test results](docs/releases/stage1-local.md)

Select PostgreSQL separately for replay, catalog updates, shared credentials, or a bounded native key service. The native profile lets two API replicas use the same key hierarchy to decrypt a stored invoice and coordinate rotation. The file-backed service supports the broader set of key operations. [PostgreSQL native profile and supported routes](docs/POSTGRES_NATIVE_ADMISSION.md) · [Transactional metadata and outbox](docs/POSTGRES_CATALOG.md)

The opt-in [patched software dependency profile](docs/DEPENDENCY_PROFILES.md) exports a separate locked build while preserving the historical FIPS source resolution and ML-KEM decision.

The opt-in [shared credential authority](docs/POSTGRES_CREDENTIALS.md) adds PostgreSQL transactions and a retained rollback floor for credentials. Native key state remains in its selected store.


[Linux audit failure and offline recovery](docs/AUDIT_TAIL_RECOVERY.md) covers incomplete writes, mandatory checkpoint checks, archived evidence and the limits of the optional read gateway.

## Quick start

Start the disposable development service from this repository:

```sh
docker compose up -d
curl --fail http://localhost:8443/health
python3 scripts/security/record_quickstart.py
```

The Python 3 example creates a fresh key hierarchy and scoped credentials in the local demo volume. It encrypts an invoice, checks that a reader gets the exact text back, revokes that reader, and checks that a second authorized reader can still read the same invoice. Each run leaves its demo resources in that volume. For persistent deployments, follow the instructions for service credentials, replay storage, TLS and backups. [Default read path](docs/DEFAULT_RECORD_READ.md), [Quick start](QUICKSTART.md), [Deployment](DEPLOYMENT.md)

## What it does

For repeatable reads, encrypt through `POST /api/v1/keys/{key_id}/records/{record_id}/encrypt`. Send JSON strings for `plaintext`, `aad` and `context`. Store the returned blob with the record ID and those two associated strings. A reader posts the blob, AAD and context to `/api/v1/records/{record_id}/decrypt`. Citadel returns the original UTF-8 string after it verifies the caller's access and the record binding. The application enforces per-record permissions within an authorized domain. Legacy single-use messages use a separate decrypt operation and replay store. [Integration guide](INTEGRATION_GUIDE.md) | [Java example](examples/java/README.md) | [.NET example](examples/dotnet/README.md)

## Architecture

General native DEK creation can retain one identity across lost responses and process restarts with an opt-in Idempotency-Key. [Creation retries](docs/GENERAL_KEY_CREATION.md)

Managed AES-256-GCM keys encrypt application bytes with a fresh service nonce and authenticated domain, key, version and caller AAD. Their invocation budget is retained outside recoverable key metadata. [Managed symmetric encryption](docs/MANAGED_SYMMETRIC.md)

Named workload handles can admit configured logical execution locations and retain policy revisions across restores. Their execution inventory separates the native AES implementation from operator location assertions. [Logical location policy and inventory](docs/LOCATION_POLICY.md)

Separate HMAC keys authenticate application messages with independent permissions for creating and verifying tags. [MAC operations](docs/HMAC_KEYS.md)

Native Ed25519 keys sign original message bytes through a bounded, domain-scoped
operation. Applications can export historical raw or SPKI public keys for
independent signature verification. [Ed25519 signing](docs/ED25519_SIGNING.md)

Software RSA-3072 keys support PSS/SHA-256 and PKCS#1 v1.5/SHA-256 signatures of explicit digests. [RSA signing](docs/RSA_SIGNING.md)

Native software RSA3072/OAEP-SHA256 accepts independently encrypted short messages through a separate domain-scoped asymmetric-decrypt purpose. [RSA-OAEP](docs/RSA_OAEP.md)

An optional OpenBao Transit connection can hold the master wrapping key in a separate software service. Citadel checks the configured provider identity before use. A provider outage withholds the record. [External custody and recovery](docs/EXTERNAL_KMS_PROVIDER.md)

Native ML-DSA signing enforces registered purpose, usage and cryptoperiod policies. [Signing policy accounting](docs/MLDSA_POLICY_ACCOUNTING.md). [CNA signing-version semantics](docs/CNA_VERSION_SEMANTICS.md). [Explicit ML-DSA parameters](docs/MLDSA_PARAMETERS.md)

Software ECDSA keys support P-256/SHA-256, P-384/SHA-384, and secp256k1/SHA-256
digest signing with standard public-key export. The secp256k1 profile returns low-S
DER signatures and uses software custody. [ECDSA signing](docs/ECDSA_SIGNING.md)

Clients exporting a versioned public key can request CRC-32C and verify the returned bytes and key identity with the standalone Go client. [Public-key integrity](docs/PUBLIC_KEY_INTEGRITY.md)

An operator can deny a principal access to a named project or ring in the file-backed API. A denial also applies to its children. The operator retains the policy through backup recovery. [Inherited permissions](docs/RESOURCE_POLICY.md)

Domain-scoped record credentials can have immutable validity windows backed by an independently retained policy digest. Pinned workload tokens also expire at the native operation boundary. [Conditional credentials](docs/CONDITIONAL_CREDENTIALS.md)

The single-writer Linux profile supports delayed destruction of native leaf versions with separate credential approval, a 24-hour review window, explicit due execution and retained version denial during stale recovery. [Version destruction](docs/VERSION_DESTRUCTION.md)

The single-writer Linux profile supports one-shot and recurring software key rotation. An authorized application can keep reading historical records after rotation. Operators can inspect a stopped store and a separately restored backup for child keys that depend on a particular wrapping-key version. Applications can retrieve a retained signing version's public key and verify historical signatures after rotation. [Scheduled rotation](docs/SCHEDULED_ROTATION.md) Â· [Dependency inspection](docs/NATIVE_DEPENDENCIES.md) Â· [Native algorithms and public keys](docs/NATIVE_ALGORITHMS.md)

| Profile | Protection and dependencies |
| --- | --- |
| Default record API | A3 uses X25519 + ML-KEM-768. A4 uses P-384 + ML-KEM-1024. Both use AES-256-GCM. Citadel manages key generation, versions, rotation, revocation and the wrapping hierarchy. |
| Provider-backed Linux API | The optional `kem-records` feature binds a tenant key to an enrolled X-Wing provider. The standalone Linux KEM service also supports authorized shared-secret decapsulation. |
| Device-root custody on Linux | An opt-in profile wraps Root and Domain secrets and computes credential verifiers on a PKCS#11 token. SoftHSM2 is the local rehearsal provider. [Setup and limits](docs/DEVICE_ROOT_PROVIDER.md) |
| Experimental dual custody | The optional `hqc-records` build and HQC-enabled provider add HQC-1 v5.1 alongside X-Wing for selected records or project wrapping keys. Both providers must participate. Root and Domain keys retain their configured custody. |
| FIPS-feature build | Reports the pinned AWS-LC module identity and operating mode. Primitive coverage, key generation, operating environment and deployment assurance have distinct boundaries. |

[A3 and A4 wire formats](WIRE_SPEC_V2.md), [Provider service](citadel-kem/README.md), [Tenant records](citadel-kem/TENANT_RECORDS.md), [Root custody](citadel-keystore/ROOT_CUSTODY_SCOPE.md), [Security guarantees](SECURITY_GUARANTEES.md)

## Security

### What the tests verified

The December 9 workspace runs passed 478 default, 479 HQC-enabled, 511 FIPS-feature tests. Counts overlap across profiles. [Profile results and exclusions](docs/releases/2026-12-09.md#workspace-qualification) The invoice rehearsal checked exact plaintext, denial, recovery and fresh signatures from restored custodians. Other runs exercised Windows startup, Redis-backed replay, systemd restart, container recreation and Kubernetes pod replacement. Operator diagnostics identify an unavailable provider; a successful authorized invoice read tests decryption end to end. [Validation matrix](VALIDATION_MATRIX.md), [Provider diagnostics](scripts/ops/README.md), [Invoice rehearsal](citadel-kem/hqc/INVOICE_REHEARSAL.md)

Physical-site recovery, representative deployment capacity, independent cryptographic review and the private-byte timing assessment remain open. [Security maturity](SECURITY_MATURITY.md), [Timing evidence](TIMING.md)

## Operations

### Revoking access during a journal outage

A global administrator can send `PUT /api/v1/revocations/keys/{id}` for a lowercase 32-character hexadecimal key ID. A 202 response means the independent checkpoint has durably accepted the denial. A running API reconciles the terminal journal automatically when it is available. Poll the same URL with GET until its status is `completed`. Repeating PUT is safe. The checkpoint permanently reserves the supplied ID, including an ID that does not exist. Verify the ID before submission. If the authority returns 503, acceptance is unconfirmed. Retry the same ID. For global administrators the original key revoke endpoint also submits a retained request during a journal outage or a storage write failure. Domain-scoped callers require healthy authority data to verify ownership. The ordinary credential DELETE endpoint can operate while the key journal is offline when the external credential store is configured.

For a bearer credential use `PUT /api/v1/revocations/credentials/{id}`. This requires an explicitly configured credential store via `CITADEL_API_KEYS_PATH`. A completed response records the credential as inactive. When the external authority and independent checkpoint are configured together, the checkpoint also retains the denial across a restore of an older credential file. Protect both from simultaneous rollback. Keep both the revocation journal and its checkpoint outside the restored data tree and retain the latest checkpoint independently. Restoring every authority to an older point in time can undo a denial.

Stop all API and CLI writers before upgrading an existing authority. The first API startup verifies the legacy checkpoint against the journal and upgrades its format. Older binaries cannot read the upgraded checkpoint. Start the new API with both authorities online. During a subsequent journal outage ordinary data operations fail closed.

### Migrating stored records

Create and activate a destination `DataEncrypting` key in the source domain. Set `record_suite` to `p384-mlkem1024` or `x25519-mlkem768` on key creation. Existing keys default to the latter. The destination retains its suite across rotation.

Send the current envelope, its original AAD and context, and the `destination_key_id` to `POST /api/v1/records/{record_id}/migrate` using a credential with both record scopes in that domain. The API returns a replacement envelope. Commit it only if the application row still has the revision that supplied the source envelope. The SQLite example in `examples/migrate_records_sqlite.py` implements this conditional update and can resume after interruption. Switch new writes to the destination, rerun conflicts, verify destination reads, and account for backups that still contain source envelopes before retiring the source.

Both managed suites use ML-KEM. This migration changes the record encryption key and suite. Existing parent keys default to A3. A Domain or KeyEncrypting key can select A4 for child wrapping using the wrapping_suite field at creation. The experimental X-Wing plus HQC profile has its own provider enrollment, migration and recovery requirements. See the [upgrade register](citadel-kem/UPGRADE_STATUS.md).

### Migrating children to a replacement KEK

Create and activate a replacement KeyEncrypting key in the same domain. Set `wrapping_suite` to `p384-mlkem1024` to use A4. Existing key versions without a suite field continue to use A3. A replacement KEK still uses its Domain parent's suite for its own protection.

Stop other API and CLI writers for this key store. Using the same data directory, master key and revocation authority as the API, run:

```sh
citadel key migrate-parent --from OLD_KEK_ID --to NEW_KEK_ID --max-children 100
```

Exit 2 means the bounded batch completed with children remaining. Run the same command again to resume. Exit 1 means an error needs investigation. Each completed child is durable independently. The command verifies the new wraps, updates affected historical versions and the configured rotation parent, and commits the child in one replacement. It skips revoked and destroyed children. The older single-key recovery command has different semantics and can recover through a revoked parent.

Keep both KEKs active throughout migration. Before retiring the source, finish with zero remaining, account for offline backups that still need it and verify reads using the replacement hierarchy. The command does not retire keys or rewrite old archives.

## Documentation

- [Overview](CITADEL_OVERVIEW.md), [application integration](INTEGRATION_GUIDE.md) and [migration](MIGRATION.md)
- [Experimental provider upgrade register](citadel-kem/UPGRADE_STATUS.md) and [deployment validation](deploy/VALIDATION.md)
- [Threat model](THREAT_MODEL.md), [replay guarantees](REPLAY_STORE_GUARANTEES.md) and [supply chain](SUPPLY_CHAIN.md)
- [Vulnerability reporting](SECURITY.md), [compliance mapping](COMPLIANCE_MATRIX.md) and [changelog](CHANGELOG.md)

## License

Citadel is dual-licensed:

- **GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)** â€” for open-source use. Full text in [COPYING](COPYING) / [AGPL-3.0.txt](AGPL-3.0.txt).
- **Commercial License** â€” for proprietary or commercial use. See [COMMERCIAL_LICENSE.md](COMMERCIAL_LICENSE.md).

AGPL permits commercial use, provided you comply with its terms â€” including that if you run a modified version as a network service, you make the source available to users of that service. The commercial license is the alternative for organizations that cannot or do not want to comply with those AGPL obligations (for example, embedding Citadel in a closed-source product or service without releasing source).

**OpenSSL/AWS-LC linking exception.** When built with the `fips` feature, Citadel links the AWS-LC library, which carries code under the OpenSSL License and the Original SSLeay License (both AGPL-incompatible). An additional permission under AGPL section 7 permits conveying that combined build; see [LICENSE-EXCEPTION](LICENSE-EXCEPTION). The default pure-Rust build links no OpenSSL-licensed code and does not rely on the exception. Third-party attributions are collected in [NOTICE](NOTICE).

Contact: commit@reposignal.io

## Author

Andre Cordero â€” andre.cordero36@gmail.com


[Native workload key handles](docs/WORKLOAD_KEY_HANDLES.md) let a scoped workload
request one stable AES key under an operator-approved KEK and declared deployment
location. The file profile retains provisioning progress across process loss.

Optional pure SLH-DSA-SHA2-128s software message signing provides a hash-based signature family, with bounded workers and independent interoperability checks. It does not change encryption defaults or claim audited provider assurance. [Profile and limits](docs/SLH_DSA_SOFTWARE.md)
