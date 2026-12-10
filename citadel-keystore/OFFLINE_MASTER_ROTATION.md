# Offline ExternalMaster rotation

This procedure covers one Linux local-pilot file keystore, one authoritative API credential file and an operator-declared set of retained CTDLBAK metadata archives. Keep writers, replicas, backup jobs, restores and older binaries stopped throughout the maintenance window. Use a fenced host and a local filesystem with durable file and directory fsync, same-directory atomic rename and advisory flock. The journal and checkpoint must remain current and independently retained. Multi-host coordinated cutover and physical-media qualification are outside this profile.

## Before the window

1. Inventory the live store, authoritative credentials, **all** retained metadata archives and current revocation authorities. Unpack retained bundles into controlled storage and plan their repackaging, or keep their original custody material under the retention policy. The tool cannot discover offline copies, expired snapshots, other deployments, or application-specific secrets. An unaccounted copy blocks retiring the old master.
2. Make and protect a verified recovery set. Include the old custody key, metadata, the current credential authority, the current revocation journal and checkpoint, ciphertexts, replay state and any external provider configuration and witnesses that this deployment uses. A metadata archive by itself does not restore an application. Record an unread encrypted canary with expected bytes for each restore. Hold the old set until all recovery checks pass.
3. Stage the new key with the existing root provider. Use a separately protected owner-only file and retain a recovery copy. Stop the current API before preparing. A restarted candidate API and CLI honor the persistent rekey fence. Other processes, older binaries, and independently configured services need operator fencing.
4. Collect the plaintext tokens for currently active credentials in an owner-only temporary JSON file mapping credential IDs to tokens. The API uses HMAC of the presented token with ExternalMaster. The coordinator verifies every token against its old verifier and computes a new verifier for that same token. Missing material blocks preparation. Reissue any unavailable active credential through the normal credential lifecycle before the window. Keep tokens out of arguments, shell history and evidence. Retain the current credential authority across restore, including its disabled entries; restoring a historical credential list can undo revocations.
5. Create an owner-controlled manifest using canonical absolute file paths. Use a fresh new key per rotation.

```json
{
  "data_dir": "/var/lib/citadel/data",
  "master": "/var/lib/citadel/custody/root.key",
  "next_master": "/var/lib/citadel/custody/next.key",
  "credentials": "/var/lib/citadel/authority/api-keys.json",
  "backups": ["/var/lib/citadel/retained/daily.ctdlbak"]
}
```

## Publish and recover

Run as the service owner using the built candidate. Allocate enough space for staged copies and local temporary files on each destination filesystem.

```sh
# For native recovery packages use the independently retained deployment authority.
export CITADEL_REVOCATION_DIR=/secure/revocations CITADEL_CHECKPOINT_DIR=/secure/checkpoint
python3 scripts/offline_master_rekey.py prepare /secure/manifest.json --helper /opt/citadel/bin/citadel-rekey-artifact --tokens /secure/active-tokens.json
python3 scripts/offline_master_rekey.py commit /secure/manifest.json
python3 scripts/offline_master_rekey.py verify /secure/manifest.json
```

Preparation creates the durable fence and a private plan with checksums for every live key file, listed backup, the credential store and the two custody keys. The helper authenticates key material and rewraps it under the new master. It also rewraps the keys inside each encrypted archive. Publication validates the inventory and staged artifacts first, then replaces one file at a time with the configured root-key file last. The whole store remains offline until verification clears the fence. Inactive credential rows retain their identifiers and disabled status. The tool preserves replay and revocation authorities in place.

After a crash, reuse the same manifest and new key. With a preparation fence but no completed plan, run prepare again. Before the first commit, cancel can abandon preparation and reopen the original store. After commit starts, rerun commit and verify to roll forward. A checksum discrepancy stops the operation for investigation. Preserve the transaction directory and fenced recovery set. Never manually remove a fence to start a partly converted store.

Verification compares every declared installed file with its prepared digest and publishes a receipt under the data directory. This is a point-in-time inventory check. Live metadata and credentials may legitimately change after service resumes. Protect the receipt and previously retained recovery materials. Cancel and successful verification discard temporary copies of the converted artifacts before clearing the fence. A cancelled transaction leaves its audit directory, and any completed preparation plan, under the data directory.

A time-bounded credential has an independently retained policy digest bound to its credential hash. Before the maintenance window, record the intended scopes, domains and original validity bounds of active conditional credentials and revoke them. After rotation, issue new credentials for the remaining authorized interval. Compare their listed domains, scopes and expiry with the originals, then confirm an allowed read and a denied write with the replacement. Confirm the old credential stays denied after restart. Preparation refuses active conditional credentials to prevent publishing a credential table that silently disables them.

## Release the maintenance window

Perform a clean restore of **every declared archive** with just the new recovery materials and current authorities. Read each canary as the surviving credential, compare all plaintext bytes, and check denial for a revoked credential and revoked key. Confirm the live store also works with the installed master. Restore original replay protections and operator configuration. Update recovery instructions, the new offline root copy, bootstrap-hash provisioning if used and any external archive checksums/signatures. Reconcile the entire retention register before authorizing destruction of an old custody copy. No rekey command deletes a recovery key or declares an external archive retired.

The VM rehearsal is in `scripts/security/clean_restore_vm.sh`. VM results apply to its declared inputs and storage model. Release candidate signing and verification are documented in `scripts/release/README.md`.
