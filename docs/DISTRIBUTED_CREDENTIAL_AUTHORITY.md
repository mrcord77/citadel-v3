# Distributed credential authority rehearsal

The A5 rehearsal uses three concurrent Linux guests on one physical host. Two run Citadel against separate key, audit and replay directories. The third exports the credential file and key-revocation journal over NFSv4.1. Its current checkpoint resides on a separate ext4 virtual disk. Each API guest mounts the same authority. A serial control channel stays available to the test operator when the service network is disconnected.

## What to check

The API opens the current credential file for each authentication snapshot. It uses a buffered reader scoped to that open file and validates the resulting credential set against the current checkpoint. Atomic replacement takes effect on the next open. An absent or incomplete credential file fails closed. This preserves a fresh authority decision while reducing the number of file reads needed to parse the JSON.

1. Record distinct guest boot IDs, negotiated NFS options and the API and CLI SHA-256 digests. Across the two clients, contend for the stable lock, sync a replacement file and its directory, and read the new contents.
2. Read an exact stored invoice using a scoped credential on both services. Revoke it on one and attempt fresh, previously unread invoices on each. Check an unaffected reader and the other-domain refusal. Restart one API and repeat.
3. Submit credential changes from both services. Confirm both inventories contain the same new IDs. Interrupt publication of a credential-file update after the checkpoint records a denial. Check the failed acknowledgement, immediate refusal on the other service, and successful idempotent retry.
4. Restore pre-revocation credential bytes while retaining the checkpoint. Repeat denied and permitted reads on both services, including after restart. Make each required authority file unavailable in turn. Check failed requests, absence of forbidden writes, and an exact read after restoration.
5. Disconnect one guest from the authority while its API remains running. Bound the disconnected request's wait at the client, perform a successful read and revoke the credential on the connected guest, then check a fresh request after reconnection. Record timeout and HTTP refusal as separate outcomes.

## Replay

Use a disposable x86-64 Linux environment with the QEMU kernel and initrd inputs described in the [clean recovery rehearsal](CLEAN_VM_RECOVERY.md). The host's installed modules for `nfsd`, `nfsv4` and `virtio_blk` must match the guest kernel. Supply the extracted Linux NFS tools and libraries for that environment, the API and CLI binaries from the selected revision, and a fresh results directory. The VM harness uses an isolated network and root-operated synthetic fixtures. Keep the virtual disks private.

```sh
python3 scripts/security/authority_vm.py "$LAB" "$NFS_TOOLS_ROOT" \
    "$API" "$CLI" scripts/security/distributed_credential_guest.py "$RESULTS"
```

To check an upgrade with the previous shipping credential format, use real executables from both revisions. Stop old writers and enroll from current trusted credential data before attempting stale recovery.

```sh
python3 scripts/security/credential_upgrade_rehearsal.py "$PREVIOUS_API" "$API" "$PREVIOUS_CLI"
```

These checks cover credential authorization on the specified shared filesystem. They use one writer per local key store and independently preserved checkpoint contents. They do not exercise concurrent key-store writers, customer-operated NFS failover, or simultaneous rollback of every retained copy. The synchronous hard mount can stall file operations during a partition. The client must make a new request after reconnecting to establish the current decision.

## Buffered credential read measurement

Two pairs of 300-second runs compared the original and buffered readers on the same three-VM KVM/TAP workload. The API binary was the only changed guest input. Each service received four simultaneous closed-loop clients. Both versions reopened the external credential file and checked the retained authority.

| Order | API | Verified / attempted | Requests/s | Saved-invoice p95 | NFS calls / verified request |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | baseline01 | 4,554 / 4,554 | 14.97 | 2.178 s | 443.2 |
| 2 | candidate01 | 6,610 / 6,610 | 21.76 | 0.677 s | 190.4 |
| 3 | candidate02 | 6,862 / 6,862 | 22.56 | 0.736 s | 187.9 |
| 4 | baseline02 | 5,162 / 5,162 | 17.06 | 1.743 s | 496.3 |

Both pairs met the predeclared limits for fewer NFS calls, saved-invoice latency and throughput. The buffered API also passed the 62-step restore, revocation and partition rehearsal. A separate native trace observed 2,577–2,633 file-read calls for each complete parse of the original synthetic credential files, and two per parse for the buffered API. These measurements apply to file-backed custody with synchronous NFSv4.1 on one physical host. See the [measurement receipt](../gauntlet/receipts/integrated-workload/2026-12-09-buffered-credentials.json).
