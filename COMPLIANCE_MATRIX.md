# Citadel control coverage

Updated December 8, 2026.

This is an implementation and evidence map for evaluating key management controls. An organization must assess its deployment, custody, procedures and regulatory obligations. The rows below describe locally tested capabilities. They provide no certification or independent control attestation.

The historical August checklist used aggregate SATISFIED totals. The current edition replaces those totals with explicit behavior and evidence boundaries. NIST SP 800-57 remains the conceptual reference for hierarchy, lifecycle, protection and recovery.

## Key hierarchy and lifecycle

| Control area | Implemented behavior | Evidence and deployment dependency |
| --- | --- | --- |
| Purpose separation | Root, Domain, KEK and DEK hierarchy with type and parent checks | Vertical hierarchy, role, cross-domain and state-machine tests |
| Generation and activation | OS randomness and explicit activation before use | Primitive KATs and live API lifecycle tests |
| Rotation and historical access | Versioned keys preserve authorized historical decryption | Stored-record rotation, restart, migration and recovery tests |
| Revocation and destruction | Terminal key states block protected operations; retained revocation work survives documented journal interruptions | Retained request, independent recovery and stale-backup tests |
| Cryptoperiod | Expiry and policy checks apply to use; operators initiate rotation and rewrap | Lifecycle tests; deployment policy and scheduling need an owner |
| External root | Linux file provider loads a 32-byte owner-controlled key | Root custody, permission, symlink and wrong-key recovery tests; separately protected backup required |

## Cryptography and agility

| Control area | Implemented behavior | Evidence and boundary |
| --- | --- | --- |
| Hybrid encryption | A3 combines X25519 and ML-KEM-768; A4 combines P-384 and ML-KEM-1024 | Known-answer and independent-provider comparisons; abstract combiner models have explicit assumptions |
| Authenticated content | AES-256-GCM binds the format's authenticated metadata; HKDF separates context | Exact-record, altered-byte, wrong-AAD/context and cross-suite tests |
| Experimental family diversity | Opt-in X-Wing plus HQC requires both providers for protected records or project wrapping | Linux native API, approval and invoice recovery tests; separate build, manifest and service dependencies |
| Stored migration | Same-domain record migration verifies source and destination plaintext; staged project KEK migration requires approval | Interrupted batch, mid-migration edit, rotation, revocation and retained-backup checks |
| Signatures | ML-DSA-65 signs and verifies application payloads, assertions and custody approvals | Functional signatures and context-binding tests; exact-version official FIPS 204 vector assurance remains separate work |
| Algorithm selection | Suite and provider versions are explicit | Older supported records remain decodable; unsupported or altered selections fail |

A FIPS-standard algorithm, a FIPS-feature build and a certified deployed system are different assessments. Citadel checks the selected backend and module mode in its optional build. Consult [supply-chain scope](SUPPLY_CHAIN.md) and the relevant module policy when assessing a particular environment.

## Protection and authorization

| Control area | Implemented behavior | Evidence and boundary |
| --- | --- | --- |
| Stored secrets | ExternalMaster protects upper hierarchy material, and parent keys protect descendants | Recovery requires every referenced parent/version and the correct root material |
| Process secrets | Zeroizing wrappers and explicit memory-lifecycle measures reduce retained material | ASan/LSan and Miri test the exercised FFI paths; a compromised process can obtain its authorized secrets |
| Workload and tenant permissions | API scopes/domain checks and Linux provider peer UID authorization | Two-domain API tests, separate provider identities and wrong-UID controls |
| Multiple approvals | Experimental release publication and custody flows require distinct signatures over matching context | Missing grant, wrong witness, altered request/receipt and one-provider denial tests; catalog and custody administrators remain trusted |
| Timing and errors | Constant-time comparisons and opaque decrypt errors within each API path | Historical secret timing observation remains open; [TIMING.md](TIMING.md) defines the measurement criteria |
| Availability | Required provider or current authority failure withholds protected plaintext | Individual outages, complete service recovery, and operator transport diagnostic checks |

## Recovery and operations

| Control area | Implemented behavior | Evidence and boundary |
| --- | --- | --- |
| Backup and restore | Encrypted metadata backup plus retained root, current credentials, revocation/checkpoint and provider state | Wrong-key refusal, exact data recovery, stale application backup and full service cold restore |
| Replay | Managed messages consume a claim; stored records permit repeat reads | File/Redis consistency and concurrent exactly-one-success tests; retention TTL and storage contract apply |
| Shared replay and credentials | Redis coordinates replay; supported shared credential authority carries current revocation | Two-process tests and Redis/container restart tests; file key storage still requires one writer per volume |
| Deployment templates | Docker Compose, systemd and Kubernetes configurations | Local startup/restart/pod replacement and PVC retention tested on one machine |
| Monitoring | API health, authenticated JSON metrics and root-run provider transport diagnostics | An authorized canary comparing exact plaintext establishes record readiness |
| Audit | Serialized JSONL hash chain resumes or refuses a damaged existing log | Independent checkpoints and exported retained copies are needed for tail deletion or complete replacement detection |
| Incident handling | Reasoned revocation and recovery tools are available | The deployment owner supplies alert routing, responders, durable logs and rehearsed access procedures |

## Remaining deployment qualification

Separate physical machines and a second operator must repeat recovery for an independent-site claim. Real-drive power loss, intended production load, long-duration operation, hardware custody and external review each need their own evidence. Current local tests preserve their exact source, feature and environment boundaries.

Use the [validation matrix](VALIDATION_MATRIX.md), [upgrade register](citadel-kem/UPGRADE_STATUS.md), [root custody scope](citadel-keystore/ROOT_CUSTODY_SCOPE.md) and [deployment validation](deploy/VALIDATION.md) when collecting deployment evidence. Record compliance conclusions against the actual installed edition and review them after any relevant code, dependency or operating-environment change.
