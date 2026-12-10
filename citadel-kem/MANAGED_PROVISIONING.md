# Resumable recipient provisioning

The Linux operator command creates one credential for an operation ID, enrolls its version, starts a provider, verifies an independent sender's complete message exchange, and atomically publishes that version for new senders. All three supported algorithms use the same workflow. Keep the operation directory, credential, authority, and publication together in the durable backup plan.

Use a local Linux filesystem that supports private file permissions, flock, atomic rename, file fsync, and directory fsync. The data root's parent must already exist under trusted administration. Managed directories must belong to root and prohibit group and other write access. Use a short root path because the provider endpoint is a Unix socket. VM tests can place this filesystem inside a disk image stored on C:.

```sh
sudo python3 managed_provision.py /var/lib/citadel-recipient invoice-key-001 xwing \
  --provider /usr/local/libexec/citadel-kem \
  --client /usr/local/libexec/citadel-kem-independent-client \
  --runtime-uid 49051 --application-uid 49052 --expected none
```

Run the same command with the same operation ID and arguments after interruption or a lost response. The command locks that operation across retries. Changing its algorithm, expected predecessor, provider path, client path, or identities fails. A surviving enrollment identifies the same key even when interruption occurred before enrollment metadata was saved. A stored enrollment or credential that has gone missing requires restoration. A retired version stays retired when its operation is retried.

The provider and independent client must be trusted, installed executables. The client implements the repository's independent interoperability interface: `CLIENT ALGORITHM DIRECTORY` produces a fresh ciphertext, sender secret, and encrypted binary test message, and `CLIENT open DIRECTORY` compares the receiver secret and exact decrypted bytes. Every provisioning attempt verifies that complete exchange before publication. It also verifies the retrieved public key's algorithm and SHA-256 version identity.

For rotation, use a new operation ID and supply the currently published version as the expected predecessor.

```sh
sudo python3 managed_provision.py /var/lib/citadel-recipient invoice-key-002 xwing \
  --provider /usr/local/libexec/citadel-kem \
  --client /usr/local/libexec/citadel-kem-independent-client \
  --runtime-uid 49051 --application-uid 49052 --expected "$CURRENT_VERSION"
```

A stale expected predecessor is rejected before another credential is generated. Concurrent operations can prepare distinct keys, but the publication directory lock allows only the operation whose expected predecessor still matches to publish. A completed operation that has since been replaced fails on retry. Existing senders and retained ciphertexts continue to use their recorded version. Explicitly retire that version only after accounting for those dependencies.

The command prints the completed operation metadata as JSON. Each operation uses `operations/OPERATION_ID/operation.json`, `credential`, `authority/`, `socket`, `service.lock`, and `service.log`. The credential belongs to the dedicated runtime UID with mode 0400. The endpoint accepts the dedicated application UID. Operation state and supervisor logs are root-private. The public selection is `publication/current.json` with the format described in README.md. Consumers need trusted read access to the publication directory and must retain the selected version with each ciphertext.

The built-in supervisor holds a lifetime lock and passes a listener to a provider running under its dedicated UID. Repeated starts converge on the same listener. The supervisor remains after the provisioning command exits. Invoke recovery during guest or host startup to restart retained active operations.

```sh
sudo python3 managed_provision.py --recover /var/lib/citadel-recipient
```

Recovery validates managed storage ownership, starts retained active providers, and waits for their expected public identities. It prints an explicit skip for unenrolled or retired operations. A published version must correspond to an active recovered operation before recovery reports success. An operation with retained integral files and missing metadata requires restoration. Recovery leaves incomplete provisioning for a retry of its original command. A service manager can supervise a particular enrolled operation using `python3 managed_provision.py --serve-operation /var/lib/citadel-recipient/operations/OPERATION_ID` as its foreground command, with the manager's usual child-process cleanup and restart policy.

To retire an ordinary managed version, use its own retained authority directory.

```sh
sudo /usr/local/libexec/citadel-kem disable \
  /var/lib/citadel-recipient/operations/invoice-key-001/authority "$OLD_VERSION"
```

The generated-key CLI uses single-authority custody. Restoring an old single authority can restore its earlier active marker. For customer keys, the [import administrator](CUSTOMER_KEY_IMPORT.md) can enroll a fresh recipient under a retained witness or require two ciphertext-specific approvals. The recovery command reads the enrolled profile and witness identity from the retained configuration.

Provisioning holds the same shared version-directory lock used by provider requests throughout readiness, functional verification, publication, and durable completion. An operator disable requires its exclusive lock and waits for that transaction to finish. The active marker is checked again after taking the lock.

The durable stage boundaries are intent, credential, enrolled, started, verified, published, and complete. The interruption qualification replaces the module's checkpoint callback in a separate test driver and exits the process at those boundaries. It retains the same disk for retry and reboot. The production command contains no CLI fault-injection switch.

## Replay the disk-backed acceptance test

Use Linux, the Citadel VM lab's kernel, matching virtio block driver, QEMU, BIOS files, BusyBox and provider guest image. Point the runner at the lab input directory and a new results directory. Use the same branch to build the service and the independent Rust client. Both executables must run with the guest's system libraries. Optional KVM acceleration can speed up local functional runs.

```sh
export MANAGED_PROVIDER=/absolute/path/to/citadel-kem
export MANAGED_CLIENT=/absolute/path/to/citadel-kem-independent-client
export CITADEL_VM_ACCEL=kvm
bash citadel-kem/interop/managed_reboot.sh "$LAB_INPUTS" "$NEW_RESULTS"
```

The guest prints the hashes of the actual service, client and test files. It uses a disposable ext4 disk. It tests two callers using the same operation ID; failed message verification; interruptions before and after publication; a prepared operation that spans reboot; exact decryption of retained and new messages; explicit denial from a restarted retired provider; and missing durable state. The host requires different kernel boot IDs and successful controls for all three algorithms. Treat the raw disk as private because it contains synthetic credentials. A successful run covers a clean guest reboot and process interruption at recorded stage boundaries.
