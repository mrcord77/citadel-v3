# Regional recovery measurements

The local recovery rehearsal uses the released signed API executable, three acknowledged encrypted invoice records, and a disposable file store. It kills the primary process, copies the stopped store to a separate standby directory, starts a new process, and compares every recovered plaintext with the originals.

Run `python3 scripts/security/regional_recovery.py /absolute/path/citadel-api /absolute/path/new-results-directory` on Linux. The directory must be new. Results and process logs remain there.

On December 15, 2026, the released API with SHA-256 `3beba257c2f44d70955f31d3b26508f2588ecacf7ee4c7156b9a0d8bb7d33f08` recovered all three records. Recovery from process kill through the final verified read took 0.552 seconds. Copying took 0.254 seconds. No acknowledged record was lost in this fixture. The retained receipt is `Citadel_Stage1_ICM/runs/regional-recovery-20261215-r2/receipt.json` in Downloads.

The first attempt omitted the ciphertext envelope from the decrypt request and received 400. Its fixture and logs remain in `regional-recovery-20261215`. The corrected request supplies the original envelope. This was a test fixture repair.

These measurements cover cold copying after process death within one WSL host. They provide no geographic failover, live replication, disaster-site RPO, or contractual availability result. A regional production deployment must define admitted locations, independently retained authorities, backup destinations, maximum data loss, recovery deadline, monitoring interval, and operator ownership. Its RPO must be measured against a retained acknowledgment ledger during replication interruption. Its RTO must include failure detection and promotion. VM tests can exercise those mechanisms as the deployment architecture is implemented.

## Integrated branch rehearsal, December 15

The unsigned debug API da872b3413aee47e3d3020ed862fd9685796f469d091e0bd76249a26074f9a46 was tested separately. The harness retained each client's ciphertext and expected plaintext outside the store. It copied a quiescent store after two writes, rotated the key, acknowledged a third write, killed the primary, and made a current copy. The current copy recovered 3/3 and qualified in 0.621 seconds from kill through the last comparison. All 30 additional serial reads matched (22.0 reads/s in this debug run). The old copy recovered 2/3 and was rejected. The PASS verdict requires the stale copy to fail that eligibility check.

This is a rehearsal decision in the test runner. No traffic router or automatic promotion controller is installed. The current copy still depends on readable primary storage and the original master key. The older snapshot result demonstrates the cost of losing post-rotation state. Serial reads on this shared host do not establish production capacity.

## Standby prepared before failure

Append `--prestage` to the replay command to copy a stopped writer before the outage. The primary resumes and reads each record. The harness then kills it, parks the primary directory and starts the prepared copy. The read-only interval is a fixture constraint. No automatic write fencing or live replication is implied.

On December 15 the pre-staged run took 0.407 seconds through the last verified read, excluding 0.212 seconds of planned copying. The fresh cold run took 0.620 seconds including copying. Each recovered all three invoices, verified 30 further reads and refused the older two-record snapshot. These are individual local observations. The separate two-boot rehearsal restored two archives with the source disk detached and verified revoked key and credential denial after restart.
