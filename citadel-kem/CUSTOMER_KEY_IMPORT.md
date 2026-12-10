# Customer key import

The Linux software provider accepts a customer-owned seed for X-Wing, ML-KEM-768 or ML-KEM-1024 through a recipient-bound import job. The transport uses the standard library's HPKE implementation with a wrapping KEM selected to match the target, HKDF-SHA256, and AES-256-GCM. X-Wing keys use X-Wing wrapping; ML-KEM-768 and ML-KEM-1024 keys use their respective ML-KEM parameter sets. The import envelope authenticates the job ID, recipient, operation ID, target algorithm, customer version, expected predecessor and expiration.

The customer must possess the algorithm's raw seed. X-Wing uses 32 bytes. ML-KEM uses 64 bytes in d||z order. Importing an expanded private key without that seed requires another supported representation. The seed is supplied through an owner-private regular file. Seed bytes never belong in command-line arguments.

Run import administration as the trusted root operator on the same protected Linux filesystem used by managed provisioning. The operation ID must be new and the customer version must come from independently deriving the customer's public key and applying Citadel's algorithm-prefixed SHA-256 identity format. Obtain the expected current version from the trusted publication before approving the import.

```sh
sudo python3 managed_import.py create /var/lib/citadel-recipient customer-key-001 \
  xwing "$CUSTOMER_VERSION" \
  --provider /usr/local/libexec/citadel-kem \
  --client /usr/local/libexec/citadel-kem-independent-client \
  --runtime-uid 49051 --application-uid 49052 \
  --expected "$CURRENT_VERSION"
```

The command returns the public descriptor path as job_public and its SHA-256 as job_public_sha256. The default lifetime is one day. Set --ttl to a value from 1 to 604800 seconds when another lifetime is required. Repeating create with the same ID and arguments returns the same committed job. Its private wrapping key stays in the operator-owned job directory. Deliver the public descriptor to the customer, and convey its fingerprint through an independently authenticated channel.

On the customer's computer, compare the authenticated fingerprint during wrapping.

```sh
citadel-kem import-wrap job.public customer.raw-seed wrapped-key.bin "$JOB_PUBLIC_SHA256"
```

The wrapper checks the descriptor fingerprint and verifies that the supplied seed derives the customer version approved for this job. The only transferred private material is the HPKE ciphertext. Import it on the recipient.

```sh
sudo python3 managed_import.py activate /var/lib/citadel-recipient \
  customer-key-001 wrapped-key.bin
```

Activation authenticates the packet, verifies the customer key's exact public identity, and commits the credential together with the accepted packet digest. The existing managed-provisioning workflow then enrolls that credential, starts its provider under the separate runtime identity, and verifies an independent sender's shared secret and authenticated binary message. The publication changes only after that verification. The managed state binds the operation to the imported customer version and ordinary retries preserve the same key. The customer can prepare a valid ciphertext before import and verify its exact message after import as an additional acceptance check.

After interruption, retry activate using the same operation ID and exact packet. A different packet is rejected once authentication and its atomic receipt commit have succeeded. The command acknowledges completion durably, retains a receipt and public descriptor, and removes the job's private wrapping key and extra plaintext credential. The managed operation retains the single runtime credential required to serve requests. Deleted filesystem blocks and preexisting backups are governed by the storage and backup policy.

Recovery uses the existing command.

```sh
sudo python3 managed_provision.py --recover /var/lib/citadel-recipient
```

Run `sudo python3 managed_import.py status /var/lib/citadel-recipient customer-key-001` to inspect the retained job. The response reports the committed receipt state, whether the customer version is currently published, and whether its deadline has elapsed. Publication may already have committed when an interrupted activation still reports `packet-received`. Checking status leaves the job in place for an explicit retry. The response contains public identifiers and dates.

List retained job IDs with `sudo python3 managed_import.py list /var/lib/citadel-recipient --page-size 50`. Use the returned `next_page_token` with `--page-token` for the next page. The local operator must already have access to the selected recipient. Tokens resume in lexical ID order across a restart. Each page observes the current inventory, so a new job inserted before the last ID appears on a fresh listing. Use `status` for the validated detail on any job.

The operator checks the deadline when activation begins. A check started before expiry can finish after the deadline. An expired job cannot start a new activation for an unpublished key. If publication committed before an interrupted response, retry can finish acknowledgement after expiry. The current published operation remains subject to normal provider lifecycle and recovery. Cancel an unused job explicitly.

```sh
sudo python3 managed_import.py cancel /var/lib/citadel-recipient customer-key-001
```

Cancellation removes its private wrapping key and any extra imported credential. If an unpublished candidate was already enrolled, cancellation disables its version first. A published or consumed import must be retired through the normal provider lifecycle. A cancelled job's operation ID stays reserved. A customer version from a cancelled, never-enrolled job can be requested under a new operation ID. Any retained enrollment, including a retired version or an ordinary generated key, prevents importing that same version under another operation ID in the same recipient. Retain the complete managed history and import receipts so that these checks survive restore.

## Guarded and two-provider custody

Use a fresh recipient directory for each provider and initialize its retained witness once with `citadel-kem init-witness "$WITNESS"`. Place the witness on a separate durable filesystem with a separately controlled recovery history. Pass `--custody guarded --witness "$WITNESS"` to the same create command. Activation enrolls the customer version in both stores. The recipient records its custody profile and witness identity. Keep the entire recipient directory, including custody.json, in its protected backup. A switch from an existing single-authority recipient requires a separate migration.

For ciphertext-specific approval, use `--custody release --witness "$WITNESS" --verification "$PROBE"`. Prepare a new synthetic sender message under the customer's public key before requesting the import. The verification directory must contain owner-private, root-owned regular files named `public`, `ciphertext`, `sender-secret` and `record`. The last file contains the independent client's authenticated test message. Reserve the probe secret for this single synthetic message. The recipient retains these files privately so it can repeat the same verification after an interruption.

1. Authenticate the public import descriptor fingerprint, wrap the seed on the customer's machine, and run activate. Without the probe lease, enrollment can finish and verification will refuse publication.
2. On the retained witness, provision the approved pair of distinct ML-DSA-65 public keys in the version slot. Each custodian reviews and signs the same witness ID, provider version, SHA-256 of the probe ciphertext and validity window. Publish the two signatures using the [release lease tool](hqc/release_lease.py). Retry activate with the same operation ID and packet. Publication requires successful decapsulation, byte-for-byte agreement with the independent sender's shared secret, and an authenticated message open.
3. For the experimental X-Wing plus HQC profile, repeat this process for the other component using its own recipient, credential, runtime identity and witness. The HQC-enabled provider accepts the 32-byte `hqc-1-v5.1` customer seed through **X-Wing HPKE**. The default provider supports the three algorithms listed above. Publish the combined application binding only after both providers have qualified. Each subsequent record needs approval for its own ciphertext at **each** provider. See the [business request and lease workflow](REQUEST_APPROVAL.md).

Each component import and publication is a separate durable operation. If one fails, keep the previous application binding active and resume the incomplete component. A successful component publication does not switch the application's combined binding. The local tests use software keys and separate operating-system identities. An independently administered deployment needs its own custody, authorization and restore arrangements.

If the operator cancels after the witness committed enrollment and before the local slot was created, cancellation disables the witness and retains the version reservation. A stale local backup cannot override that decision. An inaccessible local store still needs recovery and a retry.

During recovery, an authenticated witness slot with its active marker removed identifies a retired version. Citadel can skip that historical key and bring the current key back online, even if the old local files were restored from an earlier backup. Recovery fails if the published key is retired, the required witness is missing, or its role marker has been altered.

## Compatibility and acceptance

The transport shares primitive choices with Google's preview of quantum-safe import. The authenticated context and packet format belong to Citadel. This implementation accepts seeds for the three recipient algorithms above. It does not accept general-purpose AES keys or Google import packets. [Google Cloud KMS quantum-safe key import](https://docs.cloud.google.com/kms/docs/quantum-safe-key-import)

The local VM runner uses a fresh provider and independent RustCrypto client. The client derives the public key on the customer side and creates the test ciphertext before import. The host boots two kernels against the same ext4 data disk. Set MANAGED_PROVIDER and MANAGED_CLIENT to the built executables; CITADEL_VM_ACCEL can be kvm or tcg. Keep the resulting disk private since it contains synthetic plaintext seeds and credentials.

```sh
bash citadel-kem/interop/import_reboot.sh "$LAB_INPUTS" "$NEW_RESULTS"
```

Run the guarded and release reboot suite with `CITADEL_CUSTODIAN` set to the built Linux `citadel-custodian` executable and `custody_import_reboot.sh` in place of `import_reboot.sh`. It uses separate store and witness disks. The Linux interoperability workflow also runs the native stored-record API with imported X-Wing and HQC credentials, including a separate lease for each component of an invoice.

The Linux CI workflow exercises the same import checkpoints in separate process namespaces. The QEMU run additionally tests a full guest reboot.

Provisioning and import administration share one recipient-directory lock. An ordinary provisioning command cannot reuse an operation ID already reserved for import, and activation/cancellation verify that any existing managed operation belongs to the exact import before touching its state. Retain the import directory and recipient identity together. A missing recipient identity, changed public descriptor, moved per-job backup, changed operation ID, or altered context requires correction or restoration before activation.

An interrupted directory preparation can leave private temporary files. On the next administration command, known root-private staging directories containing only the expected regular files are removed before retry. Unknown contents are retained for operator inspection. The command removes file references and synchronizes their directories; storage policy governs the recovery of deleted blocks, snapshots and backups.
