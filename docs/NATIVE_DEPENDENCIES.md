# Direct native version references

Stop participating writers, then inspect one existing Linux file keystore:

```sh
citadel --data-dir /var/lib/citadel --output json key dependents 0123456789abcdef0123456789abcdef --version 2
```

The command reports retained native child versions whose populated stored material declares that exact `wrapping_key_id` and `wrapping_key_version`. It examines every retained version, including historical versions. Disabled versions and revoked keys still count while their material remains populated. Material marked `Destroyed` is excluded even when old wrapper fields remain as provenance. Logical `parent_id` alone does not establish a native cryptographic reference.

The JSON object contains `key_id`, `version`, `scope`, `retirement_decision`, `keys_scanned` and `dependents`. Entries in `dependents` contain the child's `key_id`, `key_version`, `key_type`, `state`, `current` and `disabled`. Results are sorted by child ID and version. No private material, wrapped payload, credential, public-key bytes or nonce is exported. The operator's filesystem permissions control access to this local command.

The scope is `selected_fenced_keystore_direct_native_references`, and the retirement decision is always `not_assessed`. An empty list establishes only that no matching populated native version reference was found in that selected store. Application ciphertext, retained backups, cold archives, writer bindings, external custody objects and other keystores require their own inventories. This result supplies one input to a retirement review. It does not authorize destruction or establish complete graph integrity, ciphertext authenticity or global absence of dependencies.

The query opens the existing `live-kek-migration.lock` and data directory without creation and holds exclusive leases on both during inspection. These leases exclude participating APIs, ordinary CLI operations and the offline rekey coordinator. A pending ExternalMaster recovery marker refuses inspection. Missing migration fences, missing key directories and active writers produce errors. Legacy stores require an existing fence initialized by a compatible service before this command can report a fenced inventory. Earlier or non-participating writers must remain stopped.

Inspection uses the existing read-only native metadata loader. It bypasses the CLI's ordinary keystore constructor, credential bootstrap, custody initialization and audit writer. It requires no master-key value and performs no secret unwrap or provider operation. Invalid arguments, missing requested keys or versions, unreadable files, ambiguous legacy wrapper fields, duplicate versions, missing native parent versions and inconsistent populated typed/legacy claims return a nonzero exit status with no partial JSON report. Successful reads and errors preserve existing file contents and do not initialize directories, keys or lock files. Native metadata is read as stored; this query performs no retained-revocation reconciliation.

The native backend's existing metadata representation determines input size. This query adds no per-key size limit. Large inventories can require substantial memory and inspection time while writers are excluded. Windows dispatch reports that the fenced Linux profile is required.

The CLI integration tests build a real hierarchy, rotate a parent and child, compare the exact references to both parent versions, exclude destroyed material, accept legacy complete references and reject inconsistent metadata. They check file contents before and after, unavailable stores, both writer leases and the recovery marker. Retained-backup rehearsal can compare the same query on the selected live and restored stores against the separate public inventory exporter.
