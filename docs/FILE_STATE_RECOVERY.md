# File state recovery qualification

The Linux file profile supports one API process per data directory. Startup must acquire the resource catalog writer lease before opening mutable credential, keystore, replay and audit state. Every process retains the lease for its lifetime. Offline CLI key mutations, hierarchy migration, revocation initialization and backup restoration also require that writer lease. Stop the service before using them. Read-only key inspection can run while the service owns the store.

The disposable functional scenario exercises G43, G44 and G45 through a compiled service. It starts a second writer on the first writer's directory, verifies startup refusal and byte-for-byte audit preservation, then races sixteen HTTP decrypts of one managed message. Exactly one response must recover the original plaintext. All losing responses must deny without plaintext. The test kills the first process and verifies that its successful claim remains denied after restart, while a fresh message decrypts correctly.

The scenario also truncates the replay store and appends an incomplete audit record while the service is stopped. Each affected startup must fail and preserve the damaged bytes. After explicitly restoring the saved files, the earlier claim must remain denied and the service must start successfully. These are synthetic recovery exercises on disposable data.

```sh
python3 scripts/security/file_state_recovery.py target/debug/citadel-api \
  --cli target/debug/citadel --output file-state-receipt.json
```

The JSON receipt records the executable SHA-256, timestamps, actual claim response statuses, every passing assertion and startup diagnostics. Failures retain their receipt and audit artifact beside it. Run on a private loopback network namespace when that environment is available. Replaying uses fresh random keys and records.

A process kill does not emulate storage power loss. A local hash chain detects incomplete lines, inconsistent sequence numbers and broken links. Whole-log replacement and removal of a valid suffix require an independently retained checkpoint to detect. The existing revocation checkpoint protects its revocation history separately from the service audit chain.

The scenario qualifies the single-writer file profile. The optional PostgreSQL replay adapter has its own qualification. Shared native key-state transactions and multi-writer key fencing require additional implementation and tests under A4. Multiple API processes using separate data directories and shared credential authority do not establish shared transactional key state.

## Audit write failure on native data operations

The native keystore checks audit health before envelope, managed AES, MAC and signing operations. It requires a successful event append before returning ciphertext, plaintext, a signature or a verification result. These checks also apply when an application calls the Rust keystore directly. File-backed audit chains latch a write failure until recovery. A completed usage reservation or replay claim can survive a withheld response. Preserve the audit file and retained replay state when recovering. A custom audit sink determines its durability guarantees through the fallible append interface.

## Checking a recovered audit log against an earlier observation

While the service is stopped or using a consistent snapshot, run
`citadel --data-dir DIR --output json audit verify-chain`. Store the reported
`record_count` and full `sha256` for each nonempty log under the service's
identity on independently protected storage. Select the newest trusted
observation for that service during recovery.

Run `citadel --data-dir DIR audit verify-chain --checkpoint-count COUNT --checkpoint-sha256 HEX`
before admitting the recovered service. It verifies the complete log, including
entries written after the observation. An empty or shorter log, a different
digest at the recorded count, or malformed later records cause a nonzero exit.
An operator can detect deletion through the retained observation. The interval
after that observation remains exposed to removal of a valid suffix. Set `CITADEL_AUDIT_CHECKPOINT_PATH` to the independently retained JSON file to require this check on every API startup. The process reads it once before opening the listener. The observation must resolve to a regular file. An absent or invalid observation, or a missing or inconsistent log, prevents startup. Publish updated observations atomically on the trusted store. The operator controls checkpoint frequency and storage permissions.

### Publishing observations from a trusted Linux operator host

Mount a consistent snapshot of the service data read-only. Give the operator a separate writable checkpoint directory on a filesystem supporting file locks, atomic replacement and fsync. Give the API read-only access to the published file. Restrict both the selected CLI executable and the checkpoint configuration to trusted operators.

Use `python3 scripts/security/publish_audit_checkpoint.py init --cli /opt/citadel/bin/citadel --snapshot /mnt/service-snapshot --checkpoint /mnt/witness/service-a.json` once, after establishing the snapshot's origin. For a separate local API account, use `--reader-group GROUP` during initialization and grant that group traversal of the trusted directory. Published files then grant the group read access. Every advance preserves that group across replacement. For later snapshots use `advance` and omit the initialization option. A successful advance verifies the previously observed prefix and the rest of the snapshot before publishing. Concurrent publishers serialize, retries accept the same history, and a missing prior observation stops an advance. Schedule advances at the interval your recovery policy allows and alert on a nonzero exit. Keep an independently retained copy of the checkpoint storage. Production durability depends on that storage and its operator permissions.
