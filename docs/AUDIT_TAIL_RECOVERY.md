# Offline recovery of an incomplete audit entry

Stop the affected Citadel process and keep its data directory private. Preserve the VM disk and operational records before recovery. The required checkpoint must come from a separately retained observation made before the storage failure. Deriving it from the damaged file alone does not establish that records were not lost.

On Linux, run the following with the stopped instance's data directory.

```sh
citadel audit recover-tail --data-dir /private/data --checkpoint-count 23100 --checkpoint-sha256 TRUSTED_FULL_SHA256 --archive /private/evidence/damaged-audit.jsonl --confirm-data-loss
```

The count above is an example. For the distinct case where a failed write left only zero bytes after the last newline, also pass `--zero-tail-bytes N` with the observed byte count. The CLI checks every trailing byte and the length. Without that flag it requires a truncated JSON object. Complete JSON missing just its newline, mixed garbage and tails above one MiB require investigation.

 Supply the actual trusted count and full digest. The command accepts only an incomplete final line after a valid prefix whose final count and digest exactly equal the checkpoint. It refuses earlier checkpoints, malformed complete records, missing checkpoints and active writers holding the audit lock. A successful command preserves every original byte in a new file with mode 0600, syncs that file and its directory, then removes the incomplete bytes from the original inode under its exclusive lock. It never automatically decides that an incomplete access record can be discarded.

Run audit verify-chain with the retained checkpoint before starting Citadel. Confirm a valid user can recover the exact record and a revoked credential remains denied. Recovery does not repair the underlying storage fault. Investigate storage and host errors before returning the instance to service.

If no exact independently retained checkpoint exists, this command must refuse recovery. Restore from trusted retained materials under the documented recovery procedure, or keep the instance unavailable while an operator investigates. Do not fabricate a checkpoint from the damaged log.

If recovery is interrupted, retain both the original and any archive. Inspect them before another attempt. The CLI does not overwrite these files.

## Before an incident

Use `citadel audit verify-chain --data-dir /private/data --output json` during a known-good, quiescent interval. Independently retain the record count and SHA-256 observation outside the data volume under separate administrative control. A periodic observation can lag behind the last good record. In that case this tool refuses recovery. The command compares values supplied by an operator and cannot establish their origin. A separately protected copy of the receipt is essential.

Stop service traffic to the instance, retain evidence, reconcile any operations already acknowledged and investigate the write error. Never retry a write just because the result was unavailable. After repair, use the original observation as `CITADEL_AUDIT_CHECKPOINT_PATH` at restart. Record the incident and the archive digest in the operator's independent incident log. A verified prefix alone cannot reconstruct the missing event or prove the underlying storage works.

## Scope and replay

On Linux the chained file writer locks its verified descriptor through every append, refuses multiple writers and checks for a changed inode, link count or size. All writers must honor advisory locks. Retain single-writer operation on other platforms. A failed append keeps the process unavailable. A restored disk alone does not reset the failure.

The opt-in loopback gateway in `scripts/security/audit_read_gateway.py` routes a single stored-record read path. The integrating supervisor supplies live child handles and a current eligibility check. The rehearsal uses immutable key snapshots, separate audit files, a common credential authority and checkpoint directories, a known positive read and a withdrawn credential. It checks eligibility before routing and again before releasing success. The gateway can try a second replica on unavailability, never on a credential rejection. It does not provide write failover, dynamic key replication or distributed fencing. Ordinary API launches still serve directly.

```sh
python3 scripts/security/test_audit_read_gateway.py
python3 scripts/security/audit_storage_recovery.py /absolute/path/citadel-api /absolute/path/citadel
```

The rehearsal uses disposable production-mode processes. A child-only file size limit triggers a real file write failure. The 328-byte case models the shape of an observed guest disk failure on a stopped synthetic fixture. It does not reproduce the physical cause. The checkpoint is captured before injection. The tests do not repair any retained incident disk.
