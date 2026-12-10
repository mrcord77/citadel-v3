# Native keys and catalog recovery

The native file profile supports one authenticated recovery package containing
the key metadata and its resource catalog. This includes workload key handles,
their reserved key identities and their provisioning progress. The operator
provides the current independently retained authority when recovering.

## Capture

Stop the API and other writers. Run the commands as the account that owns the
native file store. Use the enrolled store's existing custody and authority
configuration. The CLI takes `CITADEL_MASTER_KEY` through its environment.
The API's local-pilot custody file can be supplied through the existing secure
operator environment setup.

```sh
citadel backup create-native /protected/backups/citadel-20261210.ctdlbak
citadel backup verify /protected/backups/citadel-20261210.ctdlbak
```

The command takes the file-store writer lease for the entire capture. It
requires the enrolled source authority and a valid resource catalog, checks
catalog references against the native hierarchy, and verifies externally
encrypted material with the supplied master key. It publishes a private file
atomically and refuses to overwrite an existing output.

The version 3 archive authenticates the native key inventory, catalog and
deployment authority ID together through the existing AES-GCM and HKDF backup
construction with a distinct format domain. Moving a catalog from another
inventory into the source makes capture fail. Changing archive bytes causes
authentication failure during verification or restore.

## Restore

Configure the retained custody key and the current journal and checkpoint.
Choose a fresh data directory and restore the package.

```sh
CITADEL_DATA_DIR=/srv/citadel-recovered \
  citadel backup restore-native /protected/backups/citadel-20261210.ctdlbak
```

The command validates the complete archive and its independently retained
authority before publishing key files. It stages native keys and the catalog
behind a durable recovery marker. The API and ordinary store commands refuse
an incomplete recovery. Retry the same command with the original package to
rebuild the stage and finish. Verification of an archive remains available
while recovery is fenced.

A different package or authority cannot resume that operation. A repeat after
successful publication checks the completion record and catalog, verifies that
the expected surviving native keys are present, and performs no overwrite.
Use a new destination when its catalog has subsequently changed.

The restore applies the current retained revocation requests, destroyed-version
state and native tombstones. It keeps the authority outside the archive and
never replaces it with historical journal or checkpoint files. Missing or
mismatched authority causes refusal. Attach the current credential store and
operator deployment policy before starting the API. Application ciphertext,
replay claims and independently retained audit data keep their existing
recovery procedures.

For a build containing the operator-pinned audit-prefix verifier, configure
`CITADEL_AUDIT_CHECKPOINT_PATH` and restore the data directory's
`citadel-audit.jsonl` from its independently retained log before starting the
API. Keep the operator's checkpoint JSON outside this archive and configure its
original trusted path. That JSON records `record_count` and `sha256` from
`citadel --data-dir DIR --output json audit verify-chain`. The configured API
refuses an absent anchor or a missing, shorter or mismatching log. Retain the
log through at least the anchored prefix. Suffix loss after the last observed
checkpoint requires a later independently retained observation to detect.
The native archive never supplies or replaces this audit trust anchor.

The workload handle API continues to enforce its exact
credential, key and declared location grants.

## Existing backups

`backup create`, `backup verify` and `backup restore` continue to support their
existing standalone version 1 and 2 formats. Those archives contain native key
metadata. Historical catalog attachments remain part of their recovery sets.
Use `restore-native` for version 3 to ensure its catalog is published with its
matching keys. The key-only restore command refuses a native package.

The native file workflow requires its own writer and current independent
authority. PostgreSQL catalogs, device custody, remote provider state and
physical-host loss require their corresponding deployment recovery procedures.

## Reproduce

```sh
cargo test --locked -p citadel-keystore backup::tests
cargo build --locked -p citadel-api -p citadel-cli
sudo python3 scripts/security/key_handle_provisioning.py \
  target/debug/citadel-api target/debug/citadel native-package.json --native-package
```

The fixture exercises exact invoice recovery through the handle, missing and
mixed catalog refusal, a wrong source master, corrupt input, missing and wrong
authority, writer exclusion, a real process kill after a staged native key,
startup denial, same-package retry and stale recovery after credential and key
withdrawal. Failed interruption windows remain in its receipt.

Set `CITADEL_VM_NATIVE_PACKAGE=1` for the clean VM runner. Its source guest
creates two version 3 packages and encrypts a binary invoice with a workload
handle. The recovery guest receives the retained materials with the source disk
detached, restores each package, uses the original handle, recovers the exact
invoice and checks the existing denied credential, revoked key and replay
canaries. This local test uses separate kernels on one physical host.

Native catalog schema 4 also retains the opt-in general creation ledger. Reservations are validated against the attached inventory, and completed identities are not regenerated when material is missing. Standalone key-only backups omit this ledger. Retain the independently configured rollback controls and current authorities. [Retrying general key creation](GENERAL_KEY_CREATION.md)
