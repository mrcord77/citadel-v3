# Guarded recovery and tenant record migration

## Provision a guarded X-Wing version

Place the local authority and the witness on distinct durable Linux filesystems supporting directory fsync, flock, hard links and atomic no-replace rename. Keep the witness in a separately administered retention and recovery domain. Restoring two volumes together can roll back both copies of a decision. Protect the paths and their ancestors from workload writes. Give the provider read access to its seed and lifecycle state. Reserve enrollment and disable permissions for an operator.

The example assumes existing operator-controlled directories, a private seed directory, and a new witness. Initialize each witness once. Use the same retained witness for subsequent versions.

```sh
umask 077
citadel-kem init-witness "$WITNESS"
( set -C; citadel-kem generate-guarded xwing "$WITNESS" > "$PRIVATE/new.seed" )
version=$(citadel-kem enroll-guarded xwing "$PRIVATE/new.seed" "$AUTHORITY" "$WITNESS")
```

Deliver the file as an owner-private runtime credential. Provision the provider listener as in the [KEM operating guide](README.md), using the following socket-activated service command. Bind its public fingerprint to the trusted Citadel domain and logical key. [Tenant record configuration](TENANT_RECORDS.md)

```sh
citadel-kem serve-guarded xwing "$PRIVATE/new.seed" "$AUTHORITY" "$CLIENT_UID" "$WITNESS"
```

The guarded seed binds a randomly provisioned witness identity. Enrollment publishes role-specific version slots, witness first. Every authorized public-key retrieval and decapsulation checks both active slots under shared locks. A disable takes the witness's exclusive lock and removes and syncs its active marker before clearing the local slot. Requests denied by either store return no key material. This profile needs a fresh version. Existing single-authority versions keep their original restore semantics until their records are migrated.

For emergency disable, use `citadel-kem disable-guarded AUTHORITY VERSION WITNESS`. The command acknowledges only after both updates are durable. A crash or a local error after the witness update already makes the version unusable. Retry the same command to complete cleanup. A missing witness prohibits acknowledgement. Check the result and retry after recovery. Never initialize a replacement witness to clear a restore error. Loss of the only current witness can mean permanent loss of availability.

## Migrate application records

Use `POST /api/v2/records/{record_id}/migrate` with JSON fields `destination_key_id`, `blob`, `aad` and `context`. The source can be v1 or v2. Provision a fresh logical key and pinned destination binding in the same domain. The server requires both record scopes, opens the source under its original key and purpose, writes the destination and reads it back. Only a verified replacement blob leaves the server.

For the example SQLite schema, supply an HTTPS `CITADEL_API_URL` and a scoped `CITADEL_API_KEY`. Keep IDs stable and have every writer increment the revision.

```sh
python3 examples/migrate_records_sqlite.py records.sqlite "$NEW_LOGICAL_KEY" --tenant-records --limit 100
```

Rerun after interruption or a conflict. Updates compare the original revision, and completed rows are skipped. A bounded invocation can leave more rows. Run a final sweep after fencing writers. Migrate an offline copy of each retained backup, verify it, and replace the inventory entry only through the operator's normal retention procedure.

## Planned retirement

Fence old writers, imports and restore automation, including jobs that could republish old ciphertext after the scan. Register every retained record database. Use immutable, standalone SQLite backups and trusted SHA-256 digests. Retain the enrollment history and the separate current witness. Example inventory (paths relative to the inventory file):

```json
{"live":"records.sqlite","backups":[{"path":"archive.sqlite","sha256":"<trusted 64-digit digest>"}]}
```

```sh
python3 examples/retire_tenant_provider.py inventory.json "$OLD_LOGICAL_KEY" "$OLD_PROVIDER_VERSION" /path/to/citadel-kem "$OLD_AUTHORITY" "$WITNESS"
```

The tool holds a write reservation on the live SQLite database through disable and scans verified copies of the registered snapshots. A reference to either retirement target, missing input, malformed record or checksum mismatch stops retirement. Inventory completeness is an operator responsibility. The action disables the **provider version**. Citadel logical-key revocation uses the existing key-management API. Old seeds, backups and logical keys are never deleted by this tool.

## Deployment sign-off

1. Record the release binary hashes, storage arrangement, witness custodian, expected concurrency, acceptable p95 latency, minimum throughput and recovery-time objective for the intended deployment.
2. With synthetic control records, run the guarded exercise below. It kills a batch worker, races an edit, tests retained backup references, boots fresh services against stale local authority state and verifies scope and key denials. Keep audit JSON in a separate operator-controlled log destination.
3. On a disposable host with the existing QEMU lab configuration, run the full provider-disk rollback rehearsal. It creates two ext4 images, captures the active provider disk, kills QEMU after the disable acknowledgement, restores that disk, and checks both the disabled and active key on a third boot.
4. Have a second operator repeat the restore from the retained materials, verify exact active plaintext and expected denials, and record the outage duration. Repeat the load measurement on the intended topology against the thresholds agreed in step 1.

```sh
sudo env CITADEL_QUAL_METRICS=/operator/capacity.json CITADEL_QUAL_AUDIT=/operator/audit.json \
  python3 scripts/security/tenant_kem_records.py /path/to/citadel-api /path/to/citadel-kem --guarded
CITADEL_KEM_VM_CASE=guarded bash citadel-kem/interop/vm.sh PROVIDER API
VIRTIO_BLK_MODULE=/path/to/virtio_blk.ko bash citadel-kem/interop/guarded_power.sh PROVIDER INDEPENDENT_RUST_CLIENT
```

The fixture uses temporary storage and requires distinct filesystems for the fixture authority and /dev/shm witness. The capacity exercise runs 24 exact-message reads per session in order 1,4,4,1,1,4 concurrent clients. For sustained windows set CITADEL_QUAL_SECONDS to the number of seconds per session. The fixture defaults to 20 rate-limit tokens per second and a burst of 2,000. Set CITADEL_QUAL_RATE_RPS explicitly for a capacity run above that limit and report its value. It records raw latencies and nearest-rank p95. Application read/write/migration logs identify the authenticated credential ID, trusted key/domain/version mapping, operation and result. Provider disable logs include the operator UID, version and acknowledgement result. Provision independent log retention before production use. Local VM and hosted CI outcomes do not establish production service levels or independent human review.
