# Migration and recovery guide

Use a staged migration with an inventory of live records, retained backups, parent wrapping keys, provider versions and credentials. Keep the source data until the destination is verified and its recovery path has passed. The [historical Python prototype comparison](docs/history/PYTHON_PROTOTYPE_MIGRATION.md) is retained for older data.

## Upgrade an existing deployment

1. Stop application writes and take an encrypted metadata backup with the existing custody configuration.
2. Retain the root wrapping key, credential authority, revocation journal/checkpoint and provider witnesses in their intended independent backup locations.
3. Build the selected features from the locked revision. The default image supports Redis and local A3/A4 records. Experimental X-Wing/HQC records require the Linux `hqc-records` API feature and separately enrolled providers.
4. Reopen a copy of the deployment with the new binary and its existing keys. Verify exact stored-record plaintext, the expected key hierarchy and denial for revoked identities.
5. Perform the appropriate migration below, verify inventory again and rehearse recovery before retiring any source.

An executable compiled with a different provider may remain format compatible while having different timing and performance properties. The current ML-KEM provider decision and performance gate are recorded separately. [Timing decision](TIMING.md) | [Provider decision](PROVIDER_DECISION_LOG.md)

## Stored records and suites

`examples/migrate_records_sqlite.py` operates on a SQLite record inventory using Citadel's migration API. It preserves record identity and associated metadata, checks current application revisions and can resume batches. `examples/staged_record_migration.py` retains a candidate for independent review before replacing the live row.

The tests include edits during migration, interrupted batches, scope/domain rejection, destination rotation and exact reads after source retirement. Match the script's expected schema and API version to the application inventory before running it on retained records. Use each script's `--help` and the [tenant record guide](citadel-kem/TENANT_RECORDS.md).

Migrating a record does not automatically migrate its ancestor wrapping keys or every retained backup. `examples/provider_inventory.py` and `examples/export_wrapping_inventory.py` inventory these dependencies. `examples/retire_tenant_provider.py` gates provider retirement against declared live and retained dependencies. `examples/archive_wrapping_key.py` protects retained wrapping-key material and verifies its recovery.

## Project KEK conversion

The experimental Linux API supports conversion of every retained project-key version to X-Wing/HQC protection. Fence all key writers, prepare a candidate, obtain both providers' reviewed release grants and commit it.

```sh
citadel-api --prepare-live-kek PROJECT_KEK_ID /operator/stages/project-kek.json
citadel-api --commit-live-kek PROJECT_KEK_ID /operator/stages/project-kek.json
```

Set `CITADEL_KEK_BINDINGS` to the destination manifest. When changing an existing provider pair, set `CITADEL_KEK_PREVIOUS_BINDINGS` to the source manifest as documented. Preserve the candidate and receipt. The API's lifetime migration lock and the migration command's exclusive lock coordinate access, and commit rejects stale or altered source state. Retry the same candidate to verify the committed result. [Complete procedure](citadel-kem/STAGED_LIVE_KEK.md) | [Independent request inspection](citadel-kem/INDEPENDENT_PACKET_INSPECTION.md)

## Root custody and restore

The local-pilot root file is a 32-byte wrapping key used for at-rest material and encrypted backups. Retain the same file and its owner-only mode. Substituting another file makes the existing encrypted material unreadable. Replacing this custody root requires migration of all dependent state, including credentials and retained backups. [Root custody scope](citadel-keystore/ROOT_CUSTODY_SCOPE.md)

Restore metadata with the API and all other key writers stopped. Run `citadel backup restore ARCHIVE --overwrite --dry-run` against the intended destination first. Verification authenticates the archive; the deployment's retained authority determines whether a recovered key may still be used.

On Linux, initialize fresh retained revocation directories with `CITADEL_REVOCATION_DIR` and `CITADEL_CHECKPOINT_DIR` plus `citadel backup init-revocations`. Preserve existing deployments' journal, checkpoint and deployment identity. With an external credential authority, the current checkpoint also records retired credential IDs. Provider disable decisions belong to their own current witnesses.

When upgrading a deployment with shared credentials, stop every old replica and credential writer, then start the upgraded binary against the **trusted current** external credential file and retained history. It enrolls any already-inactive IDs before accepting requests. Confirm a retired credential is refused and a surviving credential has its expected access before starting the remaining upgraded replicas. An older snapshot used for first enrollment can omit historical denials. Keep the enrolled checkpoint current even if the credential file is restored. Older binaries can reject the extended checkpoint format. Rolling the checkpoint back to make an old binary start can discard acknowledged denials.

## Replay and credential state

Preserve unexpired replay claims during Redis or file-store changes. A new empty store cannot reconstruct prior claims. Keep decryption paused for the replay TTL if claims cannot be transferred with their remaining expiry. The file backend supports one writer. Shared Redis claims do not by themselves coordinate the key data and audit writers.

Credential migration must preserve the current `api-keys.json` and its stable adjacent lock path. A bootstrap hash configures initial access; later credential changes use the persisted authority. Scoped reader/writer credentials and revocation across restarted API processes are implemented and tested.

## Rehearse the complete recovery

The invoice rehearsal backs up the application store, SQLite, root custody key, current credentials, both provider primary files/witnesses and both custodian seeds. It stops all test services and boots new provider kernels. Acceptance requires the authorized clerk to recover the original invoice, the revoked contractor to remain denied, a disabled key to remain disabled and fresh signatures from recovered custodians to authorize a new grant.

This completed locally in two fresh sessions. The WSL orchestration kernel remained up, and all guests shared one physical host. A deployment must rehearse its own physical-host loss, independent operators and retained storage. [Replay and acceptance](citadel-kem/hqc/INVOICE_REHEARSAL.md) | [Local deployment results](deploy/VALIDATION.md)
