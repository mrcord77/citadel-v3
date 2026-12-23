# Linux audit recovery and read failover, December 21, 2026

**Engineering beta. Both 72-hour runs for this candidate were stopped by the operator.** Neither reached its final checks. The [measurement summary](2026-12-21-audit-recovery.json) identifies the tested executables and source revision. No later documentation commit changes the tested source.

## What happened

An earlier three-VM run on d09b748 encountered a guest disk write error during audit logging. One replica returned 13,473 consecutive HTTP 503 responses. The other timed out twice. Offline verification found 23,100 complete entries followed by 328 zero bytes on the affected disk. The cause of the disk error is unknown. An exact trusted checkpoint was unavailable for that incident. No attempt was made to truncate the original log.

On 6cfb75b, the Linux writer holds an exclusive lock and checks for file replacement and resizing. [Offline recovery](../AUDIT_TAIL_RECOVERY.md) requires explicit operator action, a separately retained exact checkpoint and an unused archive path. The optional gateway exercises one read route with immutable snapshots and shared authorization. Default API processes still serve directly.

## Results and boundaries

- The first workspace run had six failures. The retry used Linux-native temporary files for Unix permissions and FIFOs, serialized environment-sensitive tests, and tested both refusal before signing and failed audit persistence after signing. It passed 707 tests with 11 ignored. Ten ignored cases ran separately or as coordinated workers, including volume, software token, import and access withdrawal. The isolated timing case was excluded.
- Five runs each exercised a failed append with no additional bytes, a partial JSON write and a simulated 328-byte zero extension. All 15 recovered the exact record and upheld revocation through rejoin. Gateway reads after fault detection took 40.417 to 44.708 ms locally. The file-size limit raises a different OS error from the original guest write failure. This tests recovery behavior only.
- Three-VM pilot, 180 seconds. Both services checked 19 exact reads and four denials each and verified offline restore. The separate short service pilot verified 39 reads and 39 denials.
- The stopped service run saved 17,251 correct reads, 17,251 denials and 14 periodic trials in 34,502 seconds. The longer VM run recorded rotation, backup and revocation under load before cancellation. Neither partial run can be resumed for elapsed-time credit.
- Earlier successful 72-hour service and 100-repetition database campaigns used different executables. No production SLA, independent review, physical device validation or second-host recovery is established.

## Replay on disposable infrastructure

Use the exact source ID in the JSON summary, the committed Cargo.lock, Linux, Rust 1.96.1, Python 3, OpenSSL and a local filesystem supporting POSIX permissions and locking. Keep the Cargo target on a volume with adequate free space. The recorded builds used three Cargo jobs. Dependency caches were already populated. These commands use an empty temporary directory for disposable test data.

```sh
export CARGO_BUILD_JOBS=3
export TMPDIR="$(mktemp -d)"
export CARGO_TARGET_DIR="$PWD/target"
cargo build --locked --release -p citadel-api -p citadel-cli
cargo test --locked --workspace --no-fail-fast -- --test-threads=1
python3 scripts/security/test_audit_read_gateway.py
for run in 1 2 3 4 5; do
  python3 scripts/security/audit_storage_recovery.py "$CARGO_TARGET_DIR/release/citadel-api" "$CARGO_TARGET_DIR/release/citadel" > "fault-$run.json" || exit 1
done
```

Compare semantic outcomes, and record new executable hashes. A new build can differ byte-for-byte. The [service procedure](../REGIONAL_SERVICE.md) also requires a prepared token fixture and Docker. For the separate VM procedure, use the frozen harness from cb564b4 with scripts/security/sustained_credential_vm.py and verifier from 7ce2988 with scripts/security/verify_paced_endurance.py. Provide a Linux KVM host, isolated TAP network, guest root, kernel and tools, the API and CLI, distributed_credential_guest.py and fresh output and disk paths. Set CITADEL_A6_SECONDS to 180 for the pilot or 259200 for a fresh full run, CITADEL_A6_CONCURRENCY=1, CITADEL_A6_PACED=1, CITADEL_A6_LIFECYCLE=1 and CITADEL_A6_SEED=122601. Verify the trial using --seconds, --seed, --api-sha256 and --cli-sha256. Direct VM traffic does not use the optional gateway.

The published summary is a derived record. Raw guest disks, credentials, host-specific paths, local binaries and private logs are excluded. A repository clone does not restore the original test environment.
