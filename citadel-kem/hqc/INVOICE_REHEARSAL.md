# Northstar accounts payable rehearsal

A submission service encrypts a synthetic USD 1,275 invoice through the Citadel API. The application stores the encrypted record and its associated metadata in SQLite. An accounts payable clerk reads it back. The test compares the recovered file byte for byte with the submitted file.

Ubuntu in WSL2 runs the API, application, current credential authority and two signing processes under separate signer UIDs. Each nested QEMU Linux VM hosts exactly one provider, X-Wing or HQC. The API uses pinned authenticated TLS links to reach them. All three kernels share one physical Windows host. The test creates a local root key, short-lived certificates, provider leases and identities for each session.

## Acceptance

- Authorized readers recover the exact submitted file. Other customers and submission-only identities receive no plaintext. Altered ciphertext and a changed invoice ID fail.
- Migration of the project wrapping key must wait for signed leases on both providers. An early commit leaves its source key metadata unchanged. A completed commit can be retried.
- Twenty sequential reads recover the exact file with local p95 at or below one second. These goals apply to this invoice and host.
- Suspend one provider VM at a time. The API must withhold plaintext while it is suspended and return the exact invoice after it resumes. In the final version the same running API serves the entire sequence. For this v1 record path an unavailable parent key yields the generic HTTP 400 operation failure.
- Restore the application store and invoice database from before a contractor's credential was revoked, retaining the current authentication authority and live provider witnesses. A replacement clerk must recover the invoice within 60 seconds from the start of the local restore. The old credential must still fail.
- Disable one provider version and restore its older primary material with its current witness. Decryption must remain denied.

## Local replay

Run the selected checkout as root in disposable Linux. Supply the selected executable directory and matching VM tools through these environment variables.

```bash
export CITADEL_VM_BINARIES=/absolute/path/to/binaries
# That directory contains provider and release-bins/citadel-api,
# release-bins/citadel-custodian.
export QEMU=/absolute/path/to/qemu-system-x86_64
export QEMU_BIOS_DIR=/absolute/path/to/bios
export KERNEL=/absolute/path/to/bzImage
export BASE_INITRD=/absolute/path/to/clean-initrd.gz
export BUSYBOX=/absolute/path/to/static-busybox
mkdir /absolute/path/to/results
bash citadel-kem/hqc/replay_invoice_local.sh /absolute/path/to/results session1 --cold-restore
```

Set LD_LIBRARY_PATH if QEMU needs private shared libraries. Every session creates a fresh, separately named guest image from the current checkout and selected provider. An existing session name is refused so earlier evidence survives. The runner records hashes for its inputs and generated image. Before the scenario begins, both guests report their actual provider executable hash, which must match the selected host executable. Reusing an older image directly with invoice_vm.py fails that check when the provider differs.

JSONL events retain individual read times and the actual provider hashes. Require process exit zero and the final completed event. The guest overlay must be built as root to preserve trusted witness ownership.

Live deployment would give a real application access to Citadel and make its continuing access to real business data depend on those keys and recovery procedures. This rehearsal uses synthetic data. Providers retain their witnesses in guest memory during VM suspension. It exercises application backup recovery while that external state is current. A cold recovery of the whole host requires separately durable provider and credential state, deployment-specific backups and operators able to restore them.

## Complete service cold restore

Use --cold-restore after the session name to run the invoice workflow with two additional recovery checkpoints. The harness archives each disposable provider's primary material and witness, plus the application store, SQLite catalog, root key and current credential authority. It closes all API/TLS processes, terminates both QEMU guests, replaces the application files from backup on empty paths, then starts new provider guests from their archived files. Fresh TLS links reconnect to the same provider versions. The first checkpoint requires exact invoice recovery and continued denial for the revoked contractor. The second follows provider disable and requires the disabled version to remain unusable after another full service restore.

Raw events retain the provider boot IDs before and after recovery and the hashes of the temporary provider archives. The temporary archives contain synthetic test keys and are destroyed at the end of their restore. The WSL application/orchestrator kernel remains running. A physical host restart, storage durability under power loss, and independently operated backup media require separate environments.

The cold rehearsal also restores both synthetic custodian signing seeds, withdraws both restored grants, and verifies that the replacement clerk loses access. The custodians then authorize a new time window. Recovering the original invoice again exercises their restored signing material.
