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

## Explicit classical RSA import transport

The default import method is still HPKE. The software single-custody profile can also explicitly select `--import-method rsa-oaep-3072-sha256` on `managed_import.py create`. This wraps the same approved X-Wing 32-byte or ML-KEM-768/1024 64-byte seed; it does not import native managed AES, HMAC, RSA or signing keys. Guarded/release custody and experimental HQC targets reject this method. There is no fallback to software for hardware or external custody.

This is a classical transport compatibility option, not a quantum-safe transport upgrade. Retain default HPKE for that requirement. RSA uses the Go standard library at the module-pinned toolchain, RSA 3072/exponent 65537, OAEP-SHA256 and MGF1-SHA256. The public key is SPKI DER and the ciphertext is exactly 384 bytes. OAEP implementations use a context label, as described below; no application-defined padding is used.

Example, with the same independent customer-version approval and UIDs required by the existing workflow:

```sh
python3 managed_import.py create ROOT OPERATION ALGORITHM APPROVED_CUSTOMER_VERSION \
  --provider /absolute/path/citadel-kem --client /absolute/path/independent-client \
  --runtime-uid 1101 --application-uid 1102 --expected PREDECESSOR \
  --import-method rsa-oaep-3072-sha256
```

Use the returned `job_public_sha256` only after authenticating it through the operator's existing independent approval channel. An independent OpenSSL sender can then produce the packet:

```sh
python3 import_oaep_openssl.py JOB_PUBLIC OWNER_PRIVATE_RAW_SEED NEW_ENVELOPE APPROVED_JOB_SHA256
python3 managed_import.py activate ROOT OPERATION NEW_ENVELOPE
```

The sender never passes the seed in a command-line argument. Activation still derives and checks the approved customer identity, runs the independent shared-secret/message verification before publication, and preserves job expiry, cancellation, recipient, predecessor and exact-packet retry rules. A retry with a different import method is refused. The RSA wrapping private credential is discarded by the same completed-job cleanup used for HPKE.

The existing descriptor/envelope formats remain `citadel-import-job-v1` and `citadel-wrapped-seed-v1`; `suite` selects `RSA-OAEP-3072-SHA256-Citadel-context-v1`. Independent clients compute the OAEP label as SHA256 of the domain bytes `Citadel customer seed import v1`, then a NUL, then the exact canonical descriptor bytes excluding its single trailing LF. The descriptor is emitted without indentation, with the existing Go field order/JSON escaping. `import_oaep_openssl.py` uses the authenticated file bytes directly, so a different language need not reproduce Go escaping. This binds the recipient SPKI, job ID, imported algorithm/version and complete destination context. The label is 32 bytes; a sender must explicitly configure both OAEP and MGF1 SHA256 plus this label.

The private job JSON now permits an optional `rsa_pkcs8` field only for RSA jobs; a nonempty HPKE seed in an RSA job, or RSA private bytes in an HPKE job, is rejected. Existing HPKE descriptors, credentials and private JSON serialization retain their prior format. Private serialized buffers are cleared after use; this does not claim complete erasure of every internal big-integer allocation in the standard library.

This packet is **not a Google-compatible import packet**: Google has its own import-job contract and label expectations. Independent tests prove OpenSSL/Citadel OAEP bytes and exact customer-key recovery within this documented Citadel job protocol. RSA 4096, SHA1 wrapping, native asymmetric PKCS8 import, hardware custody and Google's client/API compatibility remain unimplemented.

Qualification replay: `go test -count=1 -v ./...` requires OpenSSL and Python3 for the independent sender tests. The published 37-case C2SP OAEP corpus is checksum-pinned and tested without edits. `CITADEL_VM_SCENARIO=import-rsa` selects the existing two-boot import lifecycle harness with the RSA method; `import` continues to select default HPKE. Neither VM result is an independent physical-host or HSM validation.

## Explicit RSA3072 + AES256-KWP seed transport

Select `--import-method rsa-oaep-3072-sha256-aes256-kwp` for single software custody only. The new suite is `RSA-OAEP-3072-SHA256-AES-256-KWP-Citadel-context-v1`. A fresh 32-byte AES key is wrapped with RSA3072/OAEP-SHA256/MGF1-SHA256 and the descriptor-bound label described above. The exact seed is wrapped with RFC5649 AES-KWP using pinned Tink Go v2.9.0. The standard byte packet is RSA ciphertext first, then KWP ciphertext: 384+40=424 bytes for X-Wing seed 32, or 384+72=456 for ML-KEM seed 64.

The sender helper recognizes the suite from the authenticated descriptor and uses OpenSSL RSA plus its independent EVP AES256-WRAP-PAD implementation. Neither the seed nor ephemeral AES key appears in command arguments. No production subprocess, custom OAEP or custom key-wrap primitive is introduced. Existing HPKE remains default and existing direct RSA remains available with its prior suite and384-byte packet. Method changes on an existing operation ID are refused.

This is the same composition of standardized primitives described by Google's RSA_OAEP_3072_SHA256_AES_256 import method, but **it is not a Google wire-compatible packet or API**. Citadel retains its own job envelope, seed format and mandatory descriptor/context label. This RSA transport is classical; it does not replace the default quantum-safe HPKE transport. The extra AES wrap supports a standardized transport method, not stronger post-quantum assurance or new native key types.

Only the existing 32/64-byte approved KEM seed targets are accepted. No short key-wrap inputs are exposed. Guarded/release, HQC, hardware/external custody, SHA1/RSA4096, native AES/HMAC/signing/RSA material import and arbitrary PKCS8 keys remain unsupported. Tink's KWP wrapping policy excludes inputs under 16 bytes; the Citadel profile is narrower still. Valid short RFC5649 vectors are explicitly outside this profile, not classified as invalid cryptography. A recovered AES key must be exactly 32 bytes, the recovered seed must have the exact target length, and its derived customer identity must match the independently approved version before any credential is published.

Existing expiry, cancellation, predecessor, recipient, exact-packet idempotency, publication verification and persistent recovery rules are retained. Secret buffers are cleared where owned; Go/Tink/RSA internals and Python copies are not claimed to be completely erased. The provider is a maintained Google Tink package with documented review/testing practices; this does not claim an independent audit of this integration or a validated FIPS module. Import files are descriptor-opened with no-follow/nonblocking flags before regular-file checks, so invalid FIFO inputs fail without waiting for a writer.

Replay the provider and independent published-vector tests with `go test -count=1 -v ./...`. `CITADEL_VM_SCENARIO=import-rsa-kwp` selects the actual three-target persistent two-boot lifecycle rehearsal, including import method/suite and packet-size assertions. The persistent store survives that reboot; it is not a detached-disk or second-physical-machine disaster recovery test.

See [capability inventory](../docs/IMPORT_CAPABILITIES.md), [Google wrapping composition](https://docs.cloud.google.com/kms/docs/key-wrapping), [Tink KWP](https://pkg.go.dev/github.com/tink-crypto/tink-go/v2@v2.9.0/kwp/subtle) and [RFC5649](https://www.rfc-editor.org/rfc/rfc5649).
