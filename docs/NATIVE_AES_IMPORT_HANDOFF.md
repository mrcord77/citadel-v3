# G12 native AES import controller candidate

The Linux coordinator qualified the recipient adapter and independent Python-to-Rust packet interoperability at the parent commit d346901. This checkout adds the durable file-catalog controller and native publication path. The new Rust code and HTTP tests require coordinator execution; no full G12, crash, restore, release, or human-review qualification is claimed.

## Usable narrow profile

Native software `KeyType::Symmetric`, AES-256-GCM, version 1, using RSA-OAEP-3072/SHA256/MGF1-SHA256 plus AES256-KWP transport. The resulting key uses the existing managed AES encrypt/decrypt API and `default-managed-aes` policy. Hardware, external custody, native historical-version import, replacement, and PostgreSQL job control are unsupported.

Prerequisites are the existing single-writer file store and catalog, root custody, active software KEK/domain, configured `CITADEL_KEY_HANDLE_POLICY` location and principal/ring/parent grant, and an operator-enrolled complete parent retention inventory backed by the independent revocation/checkpoint authority. Both Manage and KeyHandle scopes plus ordinary CreateSymmetricKey authorization are required. Current credentials, domain, resource policy, location admission and grant are checked on every operation and again around publication. The authenticated issuer is retained as its exact string (for example `ck_bootstrap`), never truncated, coerced to hex, or supplied by the customer.

The operator must enroll the parent using the existing retention API before requesting a descriptor. This controller never declares an inventory complete itself. It retains the KEK version before disclosing the descriptor and keeps the reference after cancellation/completion for backup-aware operator release. A missing authority or released/conflicting reference denies progress.

## HTTP interface

Base path:
`/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}/native-import-jobs/{operation}`

- POST base: `{ "name": "invoice", "expires_unix": <absolute Unix seconds> }`. Operation is an immutable owner-bound name in the existing ring. The server reserves fresh job and key IDs; same-owner/same-intent retries resume it. Maximum lifetime is seven days.
- GET base: retained phase, expiry, cancellation support, descriptor when prepared, and a result only when completed.
- POST base `/submit`: `{ "packet": <customer encrypted packet object> }`. Use `descriptor_utf8` encoded as UTF-8 and `descriptor_sha256` for the customer wrapper. Do not reconstruct bytes from the parsed descriptor object. Exact accepted packets resume staging/publication; different packets conflict.
- DELETE base: durably cancel reserved, prepared or staged jobs. Publishing and completed jobs cannot be cancelled. Native lifecycle operations handle published keys.

The result is `{ "key_id": <reserved identity>, "version": 1 }`. It is returned only after required audit, active native metadata, current authorization and the final catalog commit. Completed retries verify the exact original material; missing or changed material is refused. This conservative result verifier also refuses a later primary/version or policy change, rather than interpreting it as a fresh import.

## Durable protocol

Catalog schema 5 adds `imports`; schema 1-4 remain readable. General creation preserves newer schema versions. Older binaries reject schema 5 instead of silently dropping jobs. The process-lifetime store lease and existing creation mutex serialize the narrow controller. Catalog mutations merge into the latest snapshot and use the existing atomic write/fsync/rename/poison-on-uncertain-write path.

`reserved -> prepared -> staged -> publishing -> completed`

Cancellation is terminal before publishing. Recipient PKCS8 and accepted AES bytes are only serialized as hierarchy-wrapped ciphertext. The prepared credential is committed before retention registration or descriptor release. The accepted packet and wrapped stage are committed before the publishing decision. Publishing is a durable, non-cancellable commit decision: a lost response must retry the same packet. Required `NativeImportPublicationAuthorized` audit includes job, exact issuer and accepted ciphertext digest and precedes insertion of active metadata. Reconciliation reuses the retained stage; it never calls generation. Audit retries may leave multiple authorization events for the same job; this is not an exactly-once audit-delivery claim.

The wrapping parent version, suite/material, attached policy and effective policy are fingerprinted at preparation and checked before acceptance/publication. Changing them denies the job rather than silently wrapping under a new version. Native metadata retains the stage's wrapping key ID/version and wrapping mode. Existing ordinary custody and AES policy/usage/audit paths remain in force.

An uncertain catalog commit poisons the controller until restart. Native storage uncertainty leaves the publishing intent for exact reconciliation. After a completed result, missing native material is never regenerated. Store, catalog and independent authorities must be preserved together. The catalog uses the existing trusted local-file boundary; this change does not add distributed transactions, catalog anti-rollback authority, physical custody attestation, or a new backup format.

## Coordinator replay

Run in this exact checkout on the permitted cached Linux build host:

```sh
cargo test --offline -p citadel-keystore native_import --lib
CITADEL_TEST_PYTHON=python3 cargo test --offline -p citadel-keystore native_import_customer_python_interop --lib -- --ignored
CITADEL_TEST_PYTHON=python3 cargo test --offline -p citadel-api --bin citadel-api native_import_http_owner_reopen_cancel_and_customer_publication -- --ignored --test-threads=1
cargo test --offline -p citadel-keystore --lib
cargo test --offline -p citadel-api --bin citadel-api -- --test-threads=1
python3 -m unittest discover -s scripts/security -p test_native_aes_import_fixture.py -v
```

The explicit HTTP test needs Linux, cached Python cryptography, and disposable independent retention directories. It exercises the actual routes, `ck_bootstrap`, wrong owner, same descriptor after router reopen, independent wrapped packet, completed retry after reopen, cancellation conflict after publication, and durable pre-publication cancellation. Library tests cover audit append failure before activation, exact retained stage retry, ordinary AES encrypt/decrypt, wrong owner, expiry without changing a clock, cancellation, changed parent policy, changed/disabled material and missing completed material. Router reopen and serialized state tests are not process-kill or source-detached restore evidence.

Next integration must run real process cuts after reserved/prepared/staged/publishing/native-write/final-commit, concurrent same and conflicting submissions, credential/scope withdrawal during work, audit and storage uncertainty, expiry during publication, parent rotation/destruction gates, backup/restore with exact original AES invoices, and missing/changed retained stages. Repeat default native and API regression and the route/OpenAPI validator. Keep G13 changes separate when resolving shared catalog files. No successful result from these unexecuted tests is inferred.

Existing provider seed import remains unchanged. Customer fixture work is limited here to accepting actual authenticated issuer strings and testing their exact binding. Its nine Python tests are local evidence only.

## Linux process rehearsal candidate (G12 continuation)

Run from this branch with the coordinator's existing offline cache and target directory:

```sh
CITADEL_TEST_PYTHON=python3 bash scripts/security/replay_native_import_process.sh /absolute/new/disposable/g12-run
# Optional cargo feature/profile flags follow the output directory argument.
```

The wrapper retains revision, dirty patch/status, build JSON/errors/exit, replay
stdout/errors/exit and the exact test executable SHA-256. It refuses an existing
output directory. The Python runner creates a disposable file store and independent
revocation/checkpoint directories, launches only the ignored test worker by exact
name, and sends actual router requests through stdin. No sockets are opened.
`CITADEL_*` settings inherited from the coordinator are removed from child workers;
the worker uses only the existing public integration-test credentials.

The barriers and worker exist only under `cfg(test)` on Linux. Barriers after
catalog commits hold reserved, prepared, staged, publishing and completed phases;
the native-write barrier is before the completed catalog write, after native
publication and the final authorization check. The supervisor observes the marker,
retains the catalog, sends SIGKILL, waits for exit -9, and opens a new process.
No abort control is compiled into production. These are process cuts at explicit
durable boundaries, not arbitrary filesystem power-loss simulation or a cut inside
the audit syscall. The maximum hold is 60 seconds.

Individual outcomes and every request/response are retained. Assertions cover:

- Reserved identity and exact prepared descriptor recovery; original accepted
  packet resumption after staged/publishing/native-write/completed cuts.
- Four concurrent identical submissions and two valid conflicting ciphertext
  packets (one success, one 409), followed by exact-result retry.
- Independent Python cryptography AES-256-GCM invoices generated before submit,
  decrypted through the managed AES route before and after restore. Fixtures use
  public synthetic key bytes 00..1f and a unique deterministic nonce per job.
- Quiescent exact file-store snapshot, byte-hash comparison, original source
  directory detached by rename, and a new restored store path. Independent
  authorities stay current in their original directories. This is file-profile
  snapshot recovery, not native archive-format or cross-host qualification.
- Grant withdrawn between killed publication and reopen: submit/status 403 and
  no native material; reinstatement permits exact recovery. Durable cancellation.
- Ordinary version rotation makes completed import retries unavailable; missing
  completed native material is preserved separately and is never regenerated.
- Real elapsed expiry after a publishing cut denies resumption without activation;
  ordinary parent rotation after preparation denies submission after reopen.

The test router intentionally uses memory replay, as the existing integration
fixture does. This rehearsal is not credential-store, replay-store, PostgreSQL,
production executable, signing, physical custody or location certification.
Credential/scope withdrawal during a running append, audit/storage syscall
uncertainty, elapsed expiry inside an append, parent destruction, damaged stages
and the wider handoff matrix remain explicit separate gates. Do not infer G12
closure or human-review readiness from this subset. Windows static checks do not
qualify the child worker; Linux compilation and all individual outcomes are pending.

The native encrypted archive uses catalog schema 5 when a job exists. The API and archive reader use one job format. The reader checks phase, parent KEK, tenant, ring, reserved identities and native publication state before accepting the catalog. The process rehearsal now invokes the production CLI to create and restore this archive before decrypting independently produced customer invoices.

### Offline dependency inspection

Run `citadel backup wrapping-inventory path/to/native.ctdlbak` with the archive master available to the offline CLI. It authenticates the archive and prints the archive digest, per-version wrapping modes, parent version references, any stored dual-provider pins, and native import job phases with their retained wrapping versions. It reads one supplied archive. Independently enumerate retained copies before retiring a root or provider.

Use `examples/operator_inventory.py` to reconcile a declared current native snapshot, explicitly retained native archives and their import parent references with the existing provider catalog. The operator report preserves the boundary around unenumerated external copies and leaves retirement undecided. See [Operator dependency inventory](OPERATOR_DEPENDENCY_INVENTORY.md).
