# Stage 1 engineering branch

[December 21 audit recovery results and replay instructions](2026-12-21-audit-recovery.md) cover the latest local candidate. Both full-duration runs were stopped before completion.

The December 14 evidence covers interrupted native imports, signing-key restoration on a fresh guest, shared credentials, and the bounded PostgreSQL native profile. [December 14 test results](2026-12-14-stage1.md)

Applications can use scoped credentials to protect stored records and can continue reading authorized historical records across a key rotation. The following results describe local development builds. The human review is scheduled after Stage 1 engineering.

## December 10 release and follow-on work

Master revision `330d9eb` includes resumable P-384 record and HMAC key creation, PostgreSQL delivery recovery, bounded ML-DSA signing recovery for enrolled file stores, and the optional software dependency profile. The release rehearsal restored the original message and refused a revoked reader across three VM boots. Its signed executable used the default source lock. The complete Linux schema campaign passed 7,870 generated cases across 86 operations. Provisioned credentials and real external wrapping were exercised separately. [Merged changes and CI](https://github.com/mrcord77/citadel-v3/pull/38)

The follow-on branch extends signing-budget recovery to additional native algorithms and adds operator policy loading, shared PostgreSQL credentials, logical-location recovery, resumable signing creation and native software AES import. Qualification is recorded by feature and revision. The 24-hour endurance campaign, separate-host recovery and outside review have separate evidence requirements.

## Recent functional checks

The following revisions have local evidence on one physical host. Use the revision in each row when interpreting a result.

| User-visible change | What the test showed |
|---|---|
| Historical assertion verification | At 08caaef, a retained assertion verified after rotation and restart. Disabling its signing version withheld verification. Twenty-four issuance requests raced rotation and every returned assertion verified against its declared version. The intended version is checked under the signing lock. [Assertion lifecycle](../CNA_VERSION_SEMANTICS.md) |
| Native external wrapping service | On f2cc004, the API refused to start with a substitute OpenBao provider using the same key name and version. Four stored metadata files preserved their hashes. Restoring the original provider let Citadel recover the original invoice. The guest also refused reads during an outage. The provider runs in software and the TLS key-exchange group was unmeasured. [Custody profile](../EXTERNAL_KMS_PROVIDER.md) |
| Optional hash-based signatures | At 672e93c, 679 workspace tests passed with the signer enabled and 674 passed by default. Both runs had seven skips. A fresh VM signed with the recovered key. CIRCL verified the signature, and both the withdrawn credential and revoked key were denied. [SLH-DSA software profile](../SLH_DSA_SOFTWARE.md) |
| .NET application reads its stored invoices | The 344389b client and Python exchanged exact Unicode and NUL-containing records against native 24b4c46 in WSL and a Linux VM. Historical invoices survived rotation and service restart. A withdrawn credential and revoked key both failed to decrypt. Java passed the same shared scenario. [Application example](../../examples/dotnet/README.md) |
| Review of default request authorization | At 24b4c46, 666 workspace tests passed, zero failed and seven were ignored. In a fresh boot with the source disk detached, a withdrawn caller was denied and the authorized reader recovered the exact stored invoice. The optional workload identity profile passed 51 admission checks and 48 standalone checks. [Default path](../DEFAULT_RECORD_READ.md) |
| Sustained invoice use | With the cb564b4 harness, both services on one physical host passed a paced 180-second pilot, including offline restore. This pilot exercises the long-duration test procedure. Longer-run decisions require their elapsed-time records. [Test harness](../../scripts/security/sustained_credential_vm.py) |
| Restoring an old resource policy | With a separately retained current policy checkpoint, an old policy and matching old data failed startup. Restoring the current policy let the authorized colleague read the exact invoice. The withdrawn principal remained denied. [Policy publication](../RESOURCE_POLICY.md) |
| Importing a customer's software KEM seed | The default HPKE method and opt-in RSA-3072/SHA-256 transport each restored pre-import messages for three KEM targets. The RSA method uses a Citadel-specific label. [Import matrix](../IMPORT_CAPABILITIES.md) |
| Read and write capacity within a tenant | During a held write, four additional writes were refused. An independent reader in the same tenant and another tenant's writer recovered their exact invoices. [Admission settings](../REQUEST_LIMITS.md) |
| Java applications | Java and Python exchanged native v1 records over verified TLS in a Linux guest. Unicode and NUL data survived rotation and restart. The command-line example now writes UTF-8 under an ASCII console locale. [Java client](../../examples/java/README.md) |
| Lost response during key creation | An application can retry the same creation ID or read its saved status. After a VM power cut and recovery with the source disk detached, six retries returned the original key and the authorized recipient recovered the exact message. A withdrawn caller was denied. A blocked audit append can delay the status read. [Creation and recovery](../GENERAL_KEY_CREATION.md) |
| RSA signatures | The software key signed with RSA-3072 using PKCS1-v1.5 and PSS. OpenSSL independently verified the signatures. The vector campaign checked 20 published cases and rejected 180 altered inputs or verification parameters. [RSA signing](../RSA_SIGNING.md) |
| Named-key fallback | After a cold restore, the configured fallback recovered the original invoice and encrypted a new message. Inherited project denial blocked the same handle across restart. The two virtual machines ran on one physical host. [Location policy](../LOCATION_POLICY.md) |
| Damaged public-key export | An independent Go client accepted 28 versioned exports across six algorithms and rejected 252 altered responses in each of WSL and a VM. The server and verifier binaries were identical across these environments. [Client procedure](../PUBLIC_KEY_INTEGRITY.md) |
| Named project and ring permissions | On feature 4e5f31c, a project denial survived restart and a stale native restore. An authorized colleague recovered the original invoice. The policy file remained under operator control. [Configuration and recovery](../RESOURCE_POLICY.md) |
| Tenant administration | The G40 campaign at 901ab3d passed 301 HTTP checks on Linux and again in a guest, including 170 rejected operations with unchanged protected state. [Permission coverage](../NATIVE_API_PERMISSIONS.md) |
| Interrupted master-key rotation with native backups | With service binaries from `8d0cafb`, the first virtual machine lost power after one replacement. On restart the service refused eight incomplete states. After completion, a fresh guest recovered the original invoices from both native archives, and denied the retired root and revoked access. A separate three-boot run with a read-only audit witness refused missing and one-entry-short histories for both archives. [Operator procedure](../../citadel-keystore/OFFLINE_MASTER_ROTATION.md) |
| Software RSA decryption | The branch at `1051f85` passed 37 published vectors, including invalid ciphertexts. A clean guest recovered historical ciphertexts and accepted fresh messages encrypted by an outside client with the exported public key. This profile covers RSA-3072 with SHA-256, MGF1-SHA-256 and an empty label. [RSA-OAEP](../RSA_OAEP.md) |
| Software raw AES | At `be98a1a`, AES-128-GCM and AES-256-GCM interoperated with OpenSSL. The fresh guest recovered fourteen exact messages and enforced the previous usage limit and revocations. [Raw AES-GCM](../RAW_GCM.md) |
| Expiry during an operation | At `45eeea7` an operation that waited past its authorization period withheld the result. All 12 tests failed on the previous implementation and passed on the repair, including a fresh retry on the same single-use ciphertext. [Execution authorization](../EXECUTION_AUTHORIZATION.md) |
| Audit history at recovery | At `3322bc3` an operator could require the API to match a prefix retained outside the service. On Linux and in a guest, ten invalid restart conditions were refused and restoring the correct files recovered the exact invoice. Publication and storage of the observation are operator responsibilities. [Recovery procedure](../FILE_STATE_RECOVERY.md) |
| Review of lifecycle code | At `3d1b03c` the wrapping-migration and lifecycle methods moved into dedicated modules. The method bodies matched the previous revision. The workspace passed 606 tests with ten default skips. Two guest boots recovered both archives and denied revoked access with the source disk detached. [Review scope](../STAGE1_REVIEW_SCOPE.md) |
| Protected and legacy database namespaces | At `5d5c773` the database profile passed 104 protected replay checks, 54 legacy checks, 234 joint catalog and replay checks, and 19 mixed-namespace checks. [Replay recovery](../POSTGRES_REPLAY.md) |

## Earlier qualification by revision

| What was exercised | Observed result | Revision and scope |
|---|---|---|
| Interrupted master-key change | A fresh Linux guest resumed the change. A third guest recovered both archives with the source disk detached. The expected records matched, and revoked credentials, revoked keys and repeated single-use claims were denied. | Candidate `9ddf817`, three KVM guests on one host. [Recovery procedure](../CLEAN_VM_RECOVERY.md) |
| Release signer withdrawn | The guest refused to start the same signed candidate when the operator's signer policy listed its public key. With the signer authorized, recovery succeeded. | Candidate `9ddf817`, guest verifier integration `efb3739`, disposable signer and clock in each VM. [Release verification](../../scripts/release/README.md) |
| Custody outage and restart | Reads failed during a software-token outage. Restoring the enrolled token recovered the original data. A substitute token with the same ID was refused. | Candidate `9ddf817`, two additional KVM boots on the same physical host. [Device-root rehearsal](../DEVICE_ROOT_VM_REHEARSAL.md) |
| Message authentication | The service created and verified tags with HMAC SHA-224, SHA-256, SHA-384 and SHA-512. Tests exercised scoped access, rotation, historical versions and restart. Eight published RFC 4231 vectors also matched. | `2b1c2dd`, 380 live assertions and seven final native tests. [MAC operations](../HMAC_KEYS.md) |
| Managed AES encryption | SQLite invoices recovered byte-for-byte after rotation, migration and encrypted restore. An older backup recorded two uses of a three-use key. The retained authority recorded all three and refused a fourth even after the server default was raised to 100. | Combined local default Linux API SHA-256 `a39a941a1504ca56624e22b9652f8ac4a8746b740dc20e8a2f0ace1a3c6be408`, 215 checks. [Managed symmetric keys](../MANAGED_SYMMETRIC.md) |
| Application envelope encryption | Go and Python Tink decrypted one another's data over a verified TLS connection to Citadel. A 3 MiB payload stayed with the client. Both key versions recovered after restart. Changing associated data, a record ID or ciphertext failed. Revoking either the reader or wrapping key denied access. | Client integration through `9ddf817`, default API binary SHA-256 `f2b12a4d16740081b153337d7e504b6074792ad13d3697faa173161fe6c6eaaa`. [Application integration](../../INTEGRATION_GUIDE.md) |
| Shared replay history | Two API processes used a single PostgreSQL replay authority. Database loss blocked operations and the service refused an unapproved change of replay authority. | Optional PostgreSQL profile through `30fb2a9`. Key material and credential journals have separate storage requirements. [PostgreSQL replay](../POSTGRES_REPLAY.md) |
| Signing-key interoperability | OpenSSL verified the signature against the versioned DER public key. Changed messages and a different signing key were rejected. Existing raw public keys continued to verify with Rust and Go CIRCL. | 76 checks on the implementation committed at `0cd4e03`. [Native algorithms](../NATIVE_ALGORITHMS.md) |
| Shared metadata | Two API processes observed the same catalog. A consumer retained the newest metadata when older events arrived late or twice. | 179 checks using the optional PostgreSQL catalog. Native key storage still requires a single writer. [Catalog qualification](../../scripts/security/postgres_catalog_recovery.py) |
| One-hour VM workload | Two services handled 87,524 requests, including 58,352 exact reads and 14,584 expected denials. Each restored backup recovered both invoices and rejected both withdrawn credentials. | Fixed default binaries at `0c321f0`. Three guests on one physical host with one worker per service. |
| Import recovery | The operator could tell whether an imported key was published even when final acknowledgement was interrupted. Bounded listing continued across reboot for X-Wing, ML-KEM-768 and ML-KEM-1024. | Two KVM boots for status and two for listing through `8a33e8f`. |
| Workload signer rollover | During the overlap, credentials from both signing keys recovered the invoice. Withdrawing the old signer denied its credential and the new signer still recovered the same invoice. | Pinned issuer keys through `7feb46e`, 48 checks without shared admission and 51 with it. |

An operator can generate a pending file-store key, stop the service and run `citadel key activate <full-key-id>` against the same data directory. The API can then use it after restart. The 46-check CLI/API rehearsal included denial before activation, writer exclusion, exact invoice recovery and refusal to reactivate after revocation. For an enrolled store, offline `key inspect` and `key graph` apply the retained authority, including retirement receipts for missing or stale key files. Inspection requires access to the enrolled authority.

At `fdd6a62` the workspace passed 574 tests in the project's serial configuration, with eight skipped. An initial parallel run encountered four writer conflicts in environment-sharing fixtures. With separate store paths and rate budgets, the 125 API tests passed three consecutive eight-thread runs.

The full default workspace at `545971d` passed 563 tests, with eight skipped in that command. Fourteen live service scenarios passed on its binaries. Each later integration has its own test record. An unfiltered dependency scan at `9ddf817` reported RUSTSEC-2026-0042 and RUSTSEC-2026-0043 on the optional FIPS dependency. The configured dependency policy passed with its existing exceptions.

Physical-host loss, an independent operator's recovery, physical HSM custody and deployment-scale endurance remain open. The historical private-byte timing observation remains unresolved. [Validation matrix](../../VALIDATION_MATRIX.md) and [timing record](../../TIMING.md)


## Managed ECDSA and the December 10 dependency replacement

The native file-backed service on code revision `1786805` signs SHA-256 and SHA-384 digests with versioned P-256 and P-384 keys. OpenSSL verified signatures over the original invoice after key rotation and offline restore. The restored service denied signing after revocation. The test exercised 55 HTTP outcomes on the host and 55 in a guest. The clean recovery guest also read old and new invoices from two archives with the original storage detached and rejected the revoked credential, revoked key and replay.

The default workspace passed 590 tests and skipped nine. Five skipped tests passed separately with their required fixtures (OpenSSL, two volume tests, a software PKCS#11 token and unprivileged filesystem access). Three documentation examples and one isolated timing check remained skipped. The FIPS-feature, HQC, native ML-KEM and PostgreSQL/workload-token API builds each passed 125 tests. The PostgreSQL service rehearsal passed 187 checks. RustCrypto and native ML-KEM software exchanged and restored records in both directions after the elliptic-curve dependency change. The native provider also passed 60 independent vectors and 10,000 randomized round trips. The full dependency scan still reported two existing optional FIPS-provider advisories. See [supply chain](../../SUPPLY_CHAIN.md) and [signing semantics](../ECDSA_SIGNING.md).


Native workload key handles add a dedicated `key-handle` scope, exact
credential/ring/KEK grants and per-operation deployment-location checks. The
file catalog retains a key identity before generation so concurrent requests
and interrupted provisioning resume the same key. Published keys with missing
material require recovery. The supported native recovery package authenticates the key metadata and
resource catalog together. Its restore resumes behind a startup fence. [Configuration and functional replay](../WORKLOAD_KEY_HANDLES.md)


`backup create-native` and `backup restore-native` provide the native file
profile's consistent keys-and-catalog workflow. Current credential, journal,
checkpoint and custody authority remain separately retained. Standalone
version 1 and 2 backups keep their existing commands and format.
[Native recovery and interruption handling](../NATIVE_RECOVERY.md)


Explicit rotation policies can include `period_seconds` for recurring software
single-writer execution. The initial deadline remains the cadence anchor.
The new version and next deadline commit in one native metadata write. Each
occurrence rechecks current authorization, and cancellation retains a terminal
result. [Recurrence and recovery contract](../SCHEDULED_ROTATION.md)
