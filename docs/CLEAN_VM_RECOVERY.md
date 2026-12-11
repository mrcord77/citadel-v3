# Clean VM recovery rehearsal

`scripts/security/clean_restore_vm.sh` runs the API and backup CLI inside fresh
Linux guest kernels. It uses a source disk and a separate recovery-package disk.
The recovery guest receives the package disk read-only and never receives the
source disk. Networking is disabled. Synthetic key material and credentials stay
inside the private disk images.

With `CITADEL_VM_G40=1`, the guest writes its permissions result to the source disk and emits a short SHA-256 digest on the console. After the guests stop, the harness reads the result with `debugfs`, compares its digest, and includes the file in the manifest. A long serial message was once interrupted by a kernel diagnostic. The harness now parses extracted JSON and JSONL before reporting success. Keep the raw serial logs when an evidence check fails.

Set `CITADEL_VM_NATIVE_PACKAGE=1` to exercise the supported native keys-and-catalog
workflow. The source guest uses `backup create-native` for both retained
archives and records a workload handle's encrypted binary invoice. The fresh
recovery guest uses `backup restore-native` without a catalog-copy step,
recovers that exact invoice through the original handle and retains the
credential, revoked-key and replay denial checks. It receives the current
operator grant policy separately. [Native recovery commands](NATIVE_RECOVERY.md)

The preparation guest creates a Root, Domain, project KEK and two data keys. It
encrypts unique unread messages, retains two metadata backups, revokes one data
key, and revokes the bootstrap credential after creating a surviving credential.
The recovery package contains the custody key, current credential authority,
current revocation journal and checkpoint, replay claims, both metadata backups,
ciphertexts and expected plaintexts. Its inventory hashes every declared file. It contains
no copy of the live key database.

For each backup, the recovery guest initializes an empty data directory, restores
the hierarchy, and makes HTTP requests to the actual API. It checks the exact
UTF-8 bytes of the surviving message, denied access to the revoked key, and a
401 response to decrypt with the revoked credential. That credential uses a
separate unread envelope. Credential denial is checked again after API restart.
One ciphertext is consumed before rotation and another is read through the live
service after cutover. Both must be rejected as replays after each backup restore.
The live cutover also checks revoked-credential denial before the successful read.
A separate matched restore omits replay claims and confirms those same consumed
ciphertexts decrypt. This identifies replay state as the cause of denial while
preserving the API's uniform public error response.

## Replay

Run from Linux with access to the selected QEMU acceleration. The base inputs
directory must contain `inputs/kernel`, `inputs/provider-initrd.gz`,
`inputs/virtio_blk.ko`, `tools/busybox`, `tools/qemu-system-x86_64`, its libraries
and BIOS. Use a new results directory for every attempt.

```sh
sudo bash scripts/security/clean_restore_vm.sh \
    /path/to/base-inputs /path/to/citadel-api /path/to/citadel \
    /path/to/new-results
```

Set `CITADEL_VM_ACCEL=tcg` when KVM is unavailable. With
`REKEY_HELPER=/path/to/citadel-rekey-artifact`, preparation also stages an offline
master-key rotation. It first tests a wrong active credential token, verifies
that the live artifacts are unchanged, cancels the unsuccessful preparation,
and retries. A changed manifest omitting a declared backup must be rejected.
After the first durable replacement, the test confirms that API startup is
fenced, syncs the disks, and the host kills QEMU. A fresh kernel resumes the
rotation one replacement at a time. Each incomplete verification must retain
the startup fence. Final verification releases it. The export then contains
the rotated custody file, credentials and backups. Old custody must fail to
decrypt a rotated backup.

When a release candidate is available, set all three of `RELEASE_CANDIDATE`,
`RELEASE_PUBLIC_KEY`, `RELEASE_SIGNER_POLICY` (an independently retained, unexpired signer revocation list) and `RELEASE_COMMIT`. The recovery guest verifies its signed
manifest against the separately supplied public key and expected source commit
before executing candidate binaries in every guest. It compares every selected
API, CLI and artifact-helper executable and the installed coordinator byte for
byte with their signed counterparts.
Pass the candidate's API, CLI and helper binaries to the runner so those exact
binaries perform the functional recovery. The guest also executes the CLI and
helper usage entry points after verification.

## Evidence and limits

Retain every serial log and host exit status, including failures. Successful
runs record distinct boot IDs, executable and input hashes, disk hashes and the
complete overlay. `SHA256SUMS` identifies the retained evidence. Disk images
contain synthetic private key and credential bytes. Share serial logs and
public hashes separately when those images are unnecessary for review.

Set `CITADEL_VM_FILE_LIFECYCLE=1` to run the file-store CLI/API rehearsal in the preparation guest. It generates a pending data key, checks that it cannot encrypt, activates it after the API stops, recovers the exact invoice after restart and checks that revocation prevents reactivation. The host saves the guest receipt in `file-lifecycle.json`. This option requires a CLI with `key activate`.

The QEMU cut occurs after a completed durable replacement. It tests continuation
after guest loss at that boundary. Other interruption locations need the
coordinator's own fault-injection checks. Multiple guests on one host exercise
process, kernel and filesystem recovery. Recovery after loss of the physical
host and an independently operated restore remain separate qualification work.
