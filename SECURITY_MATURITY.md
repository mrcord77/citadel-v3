# Citadel security maturity

Updated December 9, 2026. The [upgrade record](docs/releases/2026-12-09.md) covers offline recovery, device custody, distributed credentials and the known availability and timing limits.

Citadel is an unaudited key management system with a working local deployment rehearsal. The default Rust envelope supports A3 and A4 hybrid encryption. An opt-in Linux deployment adds versioned X-Wing providers and an experimental HQC provider. Selecting that deployment requires its provider services, bindings and custody configuration.

## Completed local qualification

- An application submitted an invoice, stored its encrypted form and recovered the exact original through authorized HTTP requests.
- The project wrapping key moved to X-Wing and HQC with two custodian approvals. Missing approvals prevented migration.
- Operators detected individual provider outages. The running API withheld the invoice until the required provider recovered.
- Two fresh sessions recovered application state, current credentials, root material, both custodian seeds and both providers after complete service shutdown. New provider kernels preserved the enrolled versions. The revoked contractor stayed denied.
- Removing restored release grants prevented reads. Fresh signatures from recovered custodians reopened the original invoice.
- A disabled provider version stayed disabled through another complete service restore.
- Separate Docker Compose, systemd and local Kubernetes deployments recovered records while retaining replay and revocation decisions.
- The December 9 default, HQC-enabled and FIPS-feature workspace runs passed 478, 479 and 511 tests respectively. These configurations overlap. Explicit volume, permission, known-answer, compatibility, memory-safety and model checks supplement those runs.

The [validation matrix](VALIDATION_MATRIX.md), [invoice acceptance criteria](citadel-kem/hqc/INVOICE_REHEARSAL.md), [deployment validation](deploy/VALIDATION.md) and [upgrade register](citadel-kem/UPGRADE_STATUS.md) define the scope and replay procedures.

## Deployment assumptions

The local test environments shared one physical computer. The WSL application/orchestrator kernel stayed running during service recovery. The two provider kernels were replaced, and all test API and TLS processes stopped. Backups and signing identities remained under the same operator.

The file keystore and audit chain require one writer per data volume. Redis coordinates replay claims across processes. Credential revocation across API instances requires a supported shared credential authority. Separate credential files can diverge. Provider witnesses and revocation checkpoints need separately retained current state across application rollback.

The opt-in [Linux device-root provider](docs/DEVICE_ROOT_PROVIDER.md) delegates root wrapping and credential hashing to separate nonextractable token objects. Local qualification uses SoftHSM2. Physical device custody and disaster recovery require qualification with the selected device.

The Linux root provider reads a 32-byte owner-controlled file and keeps its loaded key in process memory. It offers exportable software custody. The [root custody scope](citadel-keystore/ROOT_CUSTODY_SCOPE.md) describes the wrapping dependencies and recovery procedure. The [offline master rotation](citadel-keystore/OFFLINE_MASTER_ROTATION.md) coordinates recoverable cutover of one live store, its credential authority and declared retained backups. Deployment-wide coverage depends on retention inventory and verified recovery.

## Remaining qualification

| Work | Current position |
| --- | --- |
| Independent physical recovery | Repeat with separate machines, separately administered current state and a second operator. |
| Intended production workload | Define the deployment's request mix, storage, concurrency and latency requirements, then measure that configuration. Local invoice latency is evidence for the tested workload. |
| Long-duration operation | Retain operational history and run the intended soak and failure schedule. |
| Private-byte timing finding | Open. Large whole-key timing differences have a public-matrix contribution. The separate rejection-secret observation needs its own valid calibration, attribution and confirmation. |
| Independent security review | Open. Internal tools and repeated local tests have no independent reviewer sign-off. |
| Hardware custody | Deployment-specific hardware-backed custody remains outside the implemented Linux file provider. |
| Regulatory qualification | Evaluate the actual build, operational environment and required controls. A passing FIPS-feature test does not certify the Citadel product. |

## Evidence interpretation

A capability nonce is consumed once at the keystore boundary. Managed message decryption also consumes a replay claim. Stored-record reads are repeatable while authorized. These are different operations with different expected retry behavior.

Local audit logs have hash-chain continuity and fail on a malformed existing chain. An independently retained checkpoint is needed to detect complete replacement or tail deletion. API health reports audit/revocation availability and backend metadata. Provider transport diagnostics and an authorized exact-content canary establish the additional provider and record checks.

The optional FIPS build checks linked-module identity and active mode. Consult the runtime field and [supply-chain record](SUPPLY_CHAIN.md) for the current module wording and scope. Pure-Rust seed expansion and ML-DSA signing remain outside that backend's envelope-operation boundary.

Historical observations and earlier receipts retain their original revision and environment. The current release documentation supersedes older uncompleted-work checklists; it leaves those receipts available as evidence.
