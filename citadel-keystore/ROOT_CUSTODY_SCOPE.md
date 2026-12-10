# Root and domain custody scope

This document describes the implemented custody boundary and the recovery checks run on 2026-12-08. It applies to the Linux local pilot and experimental dual-provider profile.

The separate [device-root profile](../docs/DEVICE_ROOT_PROVIDER.md) delegates upper-hierarchy wrapping and credential MAC operations to a PKCS#11 token. The file-provider hierarchy below applies to the local-pilot profile. Device enrollment uses a fresh store.

## Key hierarchy and custody

| Material | Current custody | Recovery dependency |
| --- | --- | --- |
| ExternalMaster, 32-byte AES wrapping key | Owner-only Linux file through LinuxFileRootKeyProvider, then zeroizing process memory | Original key or verified offline copy |
| Logical Root secret | AES-256-GCM wrapped with ExternalMaster | ExternalMaster and wrapped metadata |
| Domain secret | AES-256-GCM wrapped with ExternalMaster | ExternalMaster and wrapped metadata |
| Project KEK secret | Domain wrapping, or explicitly configured dual-provider wrapping | Domain and configured provider versions, authority and witness |
| Data key secret | Wrapped under its project KEK version | Complete referenced wrapping chain |
| Metadata backup | AES-256-GCM with a derived ExternalMaster key | ExternalMaster and retained revocation authority for bound backups |

A logical Root is an authority in the hierarchy. Domain runtime unwrap uses ExternalMaster directly. Rotating the logical Root creates another logical key version. It does not replace ExternalMaster or re-encrypt every Domain.

Both root-key loading and backup recovery check the custody file at the point they load it. File ownership must match the effective service UID, permissions must exclude group and other access, the size must be exactly 32 bytes, and the file must have one hard link. A symlink at the key path is rejected. Provision trusted parent paths. Keep the private custody directory owner-controlled.

ExternalMaster is exportable and resides in service process memory while the service runs. Removing its file prevents a subsequent load and restart. An already running process retains its loaded key. Emergency containment therefore requires stopping affected processes and invalidating their access to other custody services.

## Recovery procedure

1. Stop writers and retain the current independent revocation/checkpoint and provider witness stores. Pin the metadata backup, provider configuration, ciphertext databases and inventory hashes.
2. Restore ExternalMaster from its separately protected offline copy into an owner-controlled directory on the recovery host. Set the key file to 0600 or 0400 with the recovery service UID as owner. Verify with citadel-root-key check.
3. Restore metadata through restore_backup_with_provider. Bound backups require their matching current revocation authority. Keep provider lifecycle stores and witnesses current across application snapshot restore.
4. Start the recovered service with the intended provider identities and pinned configuration. Read control records through authorized decrypt and compare every plaintext byte. Exercise revoked credential and revoked hierarchy-key denials before reopening writers.
5. Record custody file identity, backup hashes, current journal/checkpoint and witness identities, executable hashes, denial results and recovery time. Keep secret bytes out of logs and evidence packages.

The service creates the root-key file with create_new and syncs its contents. Creation now also syncs the containing directory before returning success, asking the filesystem to persist the new directory entry. A sync error is reported. Retain the existing file and investigate a failed creation before retrying. Creation never overwrites it.

## Retirement boundaries

Use catalog-based provider retirement for provider versions. Register live and retained record databases, wrapping inventories, cold archives, and loaded writer bindings. A reference or failed verification blocks retirement. Fence writers and restore jobs during the final check and disable. Catalog completeness depends on the operator's actual retention registry.

Keep ExternalMaster while any retained Root, Domain, metadata backup or credential artifact depends on it. Provider retirement does not retire ExternalMaster. The [offline rotation procedure](OFFLINE_MASTER_ROTATION.md) covers one fenced live store, its credential authority and explicitly declared retained metadata archives. Unlisted and independently administered copies require separate inventory and recovery.

## Fresh local evidence

The new root-custody recovery test writes a full Root -> Domain -> Project KEK -> Data key hierarchy to a file backend. It encrypts a 4,097-byte binary message, backs up metadata, closes the keystore and provider, copies the custody key to a recovery path and removes the original file. Recovery through a newly opened provider and a new file backend returns the exact message through authorized decrypt. Revoking the Domain denies that read immediately and after reopening the recovered file store. A different custody key fails backup recovery.

Run from the repository root:

```sh
CARGO_TARGET_DIR=/home/andre/citadel-tenant-target /home/andre/.cargo/bin/cargo test -p citadel-keystore --test root_custody --test restart_durability -- --nocapture
```

The 2026-12-08 run passed 6 root-custody tests and 8 restart-durability tests. Raw output is retained in /home/andre/citadel-custody-20261208/custody-and-restart.log.

These checks executed under Ubuntu WSL2 on one physical machine with synthetic records. They exercised recovery correctness, access denial and filesystem restart behavior. Physical power-loss behavior, independent operator recovery, hardware-backed root custody and deployment-wide ExternalMaster rotation still require their corresponding implementations or qualification.

## Additional local checks

The local-pilot startup script passed the hash bootstrap, permission and symlink
rejections, environment-root rejection, different-provider separation and live
API health check. It now honors CARGO_TARGET_DIR when starting the binary it
built. Output is in local-pilot-startup.log beside the custody evidence.

Run the retirement dependency policy checks with
python3 scripts/security/provider_inventory_policy.py. All six cases passed,
including retained record, writer binding and wrapped-child blockers, a clear
catalog permitting the disable callback, a checksum failure and a retained
coverage mismatch. These SQLite checks use an explicit verifier stub and test
inventory and disable gating. Provider cryptography and real provider disable
are exercised in the guarded provider integration tests. Raw policy output is
in retirement-policy.log. The first fixture run used an incorrect record-format
label and was rejected. Its output is retained as
retirement-policy-first-fixture-error.log.

An interrupted root-file creation can leave a partial file. The additional
root-custody test confirms both open and create retry reject that file and
preserve its bytes. If the file contents were fully written but parent sync
fails, creation reports the error and retains the file for custody inspection.
A subsequent init cannot replace it. The local filesystem tests do not induce
physical power failure during directory sync.

The December 8 run excluded offline ExternalMaster rekey. This is separate
from the demonstrated recovery using an unchanged custody key and from project
KEK migration.

The full citadel-keystore suite also passed 97 tests. Its default run skipped
one directory-permission test and two documentation examples. The permission
test was then executed explicitly as UID 1000 and passed. The two documentation
examples remain ignored examples. Output is in keystore-full.log and
denied-directory-ignored-test.log. The large-entry replay cache test took about
166 seconds as part of this run.
