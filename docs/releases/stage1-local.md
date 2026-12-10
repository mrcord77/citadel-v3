# Stage 1 engineering branch

Applications can use scoped credentials to protect stored records and can continue reading authorized historical records across a key rotation. The following results describe local development builds. The human review is scheduled after Stage 1 engineering.

| What was exercised | Observed result | Revision and scope |
|---|---|---|
| Interrupted master-key change | A fresh Linux guest resumed the change. A third guest recovered both archives with the source disk detached. The expected records matched, and revoked credentials, revoked keys and repeated single-use claims were denied. | Candidate `9ddf817`, three KVM guests on one host. [Recovery procedure](../CLEAN_VM_RECOVERY.md) |
| Release signer withdrawn | The guest refused to start the same signed candidate when the operator's signer policy listed its public key. With the signer authorized, recovery succeeded. | Candidate `9ddf817`, guest verifier integration `efb3739`, disposable signer and clock in each VM. [Release verification](../../scripts/release/README.md) |
| Custody outage and restart | Reads failed during a software-token outage. Restoring the enrolled token recovered the original data. A substitute token with the same ID was refused. | Candidate `9ddf817`, two additional KVM boots on the same physical host. [Device-root rehearsal](../DEVICE_ROOT_VM_REHEARSAL.md) |
| Message authentication | The service created and verified tags with HMAC SHA-224, SHA-256, SHA-384 and SHA-512. Tests exercised scoped access, rotation, historical versions and restart. Eight published RFC 4231 vectors also matched. | `2b1c2dd`, 380 live assertions and seven final native tests. [MAC operations](../HMAC_KEYS.md) |
| Application envelope encryption | Go and Python Tink decrypted one another's data over a verified TLS connection to Citadel. A 3 MiB payload stayed with the client. Both key versions recovered after restart. Changing associated data, a record ID or ciphertext failed. Revoking either the reader or wrapping key denied access. | Client integration through `9ddf817`, default API binary SHA-256 `f2b12a4d16740081b153337d7e504b6074792ad13d3697faa173161fe6c6eaaa`. [Application integration](../../INTEGRATION_GUIDE.md) |
| Shared replay history | Two API processes used a single PostgreSQL replay authority. Database loss blocked operations and the service refused an unapproved change of replay authority. | Optional PostgreSQL profile through `30fb2a9`. Key material and credential journals have separate storage requirements. [PostgreSQL replay](../POSTGRES_REPLAY.md) |

The full default workspace at `545971d` passed 563 tests, with eight skipped in that command. Fourteen live service scenarios passed on its binaries. Each later integration has its own test record. An unfiltered dependency scan at `9ddf817` reported RUSTSEC-2026-0042 and RUSTSEC-2026-0043 on the optional FIPS dependency. The configured dependency policy passed with its existing exceptions.

Physical-host loss, an independent operator's recovery, physical HSM custody and deployment-scale endurance remain open. The historical private-byte timing observation remains unresolved. [Validation matrix](../../VALIDATION_MATRIX.md) and [timing record](../../TIMING.md)

