# PostgreSQL native record admission and bounded HTTP profile

This branch implements an explicit `PostgresNativeStore` backend for the native
Root/Domain/KEK/DEK hierarchy. The bounded core library and HTTP profile passed on `2032c94` in hosted run
[`49310757579`](https://github.com/mrcord77/citadel-v3/actions/runs/49310757579).
The backend passed 49 functional checks, and two real API processes passed all
74 HTTP assertions. The keystore regression suite passed 234 tests with two
ignored, and the API suite passed 149 with zero ignored. Both strict lint gates
passed. Qualification of the combined integration candidate remains separate.

The two APIs created and activated each other's keys, recovered the exact original
invoice after rotation, and returned one success and one conflict for concurrent
requests using the same expected revision. Credential and key withdrawal denied
subsequent reads. Native-only substitution, rollback and missing-checkpoint
controls returned 503 while shared credentials remained usable. The audit failure
control withheld plaintext, and another process recovered the unchanged invoice.

The retained evidence ZIP is `Citadel_Postgres_Native_2032c94_20261214.zip` with
SHA-256 `91777179d55a44bac97760c1aa31e71bc1acf65a9f974d7a39cb915d708454c0`.
It includes the failed earlier campaigns, source/tool records, hashed executables,
raw reports and replay drivers. The `9f4b83d` API campaign stopped because its
driver omitted the required revocation reason and failed to retain a non-JSON
error response. The corrected driver was rerun from the beginning on `2032c94`.

The backend is an authoritative PostgreSQL native record store, not a replicated
copy of a file directory. Each mutation locks the namespace row, compares the
complete observed native record, validates its current ancestors and publishes
one new generation. A stale independent writer is refused. Plain `put` inserts
only an absent, pending version-1 key; it cannot overwrite an existing record.
This makes an omitted read/modify/write conversion fail closed.

The additive `StorageBackend::compare_and_put` compatibility default preserves
existing single-writer backends. The PostgreSQL override supplies actual
conditional publication. Activation, rotation, primary/version enablement,
revocation, expiration and stored-record encryption usage use this operation.
The old wire formats and primary revision meaning are preserved. This does not
make every multi-key workflow atomic.

## Admission and custody

Use a separately initialized PostgreSQL replay authority for its supported
loopback/Unix-socket connection policy and bounded worker/deadline contract.
Configure the existing independently retained revocation authority and
`CITADEL_POSTGRES_NATIVE_CHECKPOINT` to an absolute file path in an existing,
separately retained directory. Initialization requires a stopped, existing,
absolute native key directory and acquires its parent data-directory writer
lease. Existing JSON key files refuse implicit migration. Each participating
writer must be stopped before enrollment.

The library's explicit initializer creates a namespace, an independent native
floor enrollment and a `.postgres-native-binding` marker. Normal open never
initializes missing state. New FileBackend constructors refuse that marker.
Historical executable downgrades and already-open nonparticipating writers are
outside this enrollment contract; keep them stopped and retain deployment
configuration.

The actual software master is checked with a public enrollment canary using the
existing `rekey::encrypt_material/decrypt_material` implementation. There is no
new cipher or padding implementation. Stored Root/Domain secrets must have valid
existing AES wrapping under that master; KEK/DEK secrets retain their typed parent
Citadel envelopes and exact historical wrapping references. Plaintext, device,
live/HQC custody and non-core key types are refused. The constructor retains its
software master in zeroizing memory. This is exportable software custody.

A separately retained generation and canonical complete-native-state digest is
checked on every operation. Its lease spans the database transaction; the floor
is synchronized after commit before returning success. Older full database
restores and same-generation substitutions refuse service. Canonicalization
sorts nested objects, including native tag maps, while preserving array order.
Independent revocation intent remains effective even if a database publication
fails or is restored. The floor and denial authority are trusted retained state;
rolling them back with the DB invalidates this guarantee.

The namespace has at most 10,000 records and a 16 MiB serialized payload. Public
key hex is bounded at 16 KiB and each encrypted private-material string at 64 KiB.
Runtime roles need SELECT on native schema/enrollment and UPDATE(revision,payload)
on `native_key_authorities`, plus existing replay read privileges. They do not
need native-row insertion, deletion or enrollment/canary update privileges.

## Functional gate

The synthetic probe uses two independent Keystore/StateEnforcer contexts and
fresh OS processes with actual cryptographic input/output, not mocked SQL or
constant success responses. Its fixed public test master is exclusively for the
disposable test. The qualified library driver checks:

- exact original stored-record plaintext through the other context/process;
- exactly one winner for concurrent revision-bound rotation and observed-record
  CAS, with one successful rotation audit event and no false rotation event;
- old ciphertext after rotation and a separate control ciphertext after revoke;
- acknowledged withdrawal, stale complete DB refusal and exact current restore;
- wrong master, unconditional overwrite and plaintext admission refusal;
- full-state canonical tag preservation, same-generation substitution refusal,
  missing floor, DB outage and return to service with the same ciphertext.

```sh
cargo build --locked -p citadel-keystore --features postgres-backend \
  --example postgres_native_probe
python3 scripts/security/postgres_native_recovery.py \
  --probe target/debug/examples/postgres_native_probe --output /new/results
```

The feature-branch `Native transactional admission` workflow records the actual
source/tool versions, runs regression/lint gates and retains failed evidence.
Only its completed receipts can qualify these claims.

## Deliberate limits

The opt-in HTTP profile uses `CITADEL_NATIVE_STORE=postgres` with the
`postgres-backend` build, the software master, PostgreSQL credentials/replay and
separately retained native/credential/revocation checkpoints. Explicit enrollment
uses `citadel-api --init-postgres-native` for each stopped replica after replay
and revocation initialization. It accepts an empty native directory, and startup
requires the existing enrollment. Every key access refreshes its local enforcer
registration from the current shared native hierarchy. A middleware allowlist
rejects unsupported routes before handlers can create local operation ledgers.

The HTTP campaign checks cross-replica generation/activation, exact original
stored records, conflicting rotations, historical ciphertext, independent key and
credential withdrawal, restart, unsupported-operation refusal and native-only
checkpoint/substitution failures while the credential endpoint remains usable.
The API campaign also isolates an older native row snapshot while keeping current
credentials usable, and checks native readiness and required audit failure.
The library gate separately covers complete stale DB rollback, outages and canonical CAS.

There is no credential/key single-transaction authorization boundary or native
file migration in this milestone. No HSM/FIPS, HQC, signing,
MAC, managed/raw AES, custom policy, scheduling, destruction, retirement,
metadata deletion or multi-key rewrap profile is qualified. Unsupported writes
refuse rather than falling back to files. The HTTP authorization path refreshes
its enforcer registration from the current native hierarchy, and startup rejects
additional policy configuration outside the admitted native profile. Standalone
library callers remain responsible for their own enforcer registration and policy
configuration.
Audit sinks retain their existing contract: cryptographic result delivery uses
required audit append, while lifecycle publication and per-replica audit are not
one database transaction. A database/floor/audit failure can follow a committed
state change and must not be interpreted as proof that no change occurred.
Independent-host failover and physical durability require separate qualification.

## Native promotion rehearsal

`scripts/security/postgres_native_failover.py` extends the replay promotion
fixture to the admitted native HTTP profile. The hosted Linux workflow uses a
real synchronous primary/standby pair, stops the original primary before manual
promotion, adds a replacement synchronous standby and reconnects two API
processes through the new endpoint. It checks exact original and rotated stored
invoices, acknowledged native payload equality, revision-bound rotation, retained
credential denial and key withdrawal. API restart performs normal open against
the existing enrollment and checkpoints.

The isolated control retains a physical clone from before the acknowledged
lifecycle changes. All application writers stop before this clone becomes
writable. The control aligns its credential authority to isolate the native
generation check while preserving the old native payload. It tests refused
startup and then a native-only rollback while authenticated credential inspection
remains usable. Restoring the exact current native row must recover the original
messages and retain the withdrawn identity's denial. The separate clone is a
diagnostic fixture and never rejoins the active pair.

```sh
python3 scripts/security/postgres_native_failover.py \
  target/debug/citadel-api target/debug/citadel /new/native-promotion-evidence
```

The complete rehearsal passed all 91 native HTTP assertions at `5ec4eea` in
[hosted run 49320476089](https://github.com/mrcord77/citadel-v3/actions/runs/49320476089).
The original replay promotion regression also passed its 21 checks. Both
campaigns removed every disposable database container and network. The exact
acknowledged native payload at generation 15 survived promotion. The subsequent
conditional rotation advanced the current native state to generation 16, while
the isolated old physical clone retained generation 9 and was refused. Restoring
the exact current native row recovered the original historical messages.

The API SHA-256 was `72c753c7a51c6348a19e2af9db6607c6ac7d5e49bf564e552957824eda7c1fdf`
and the CLI SHA-256 was `fa364ae4b811221fe72596d97eab3b23428d2c3fc8e590d7799370296eab7a61`.
The native receipt SHA-256 is `c97d36558bdb5a56ed7e6ac2b7e8eda61d8756f6f10dcce5861e208ba352cb10`.
The earlier integrated run stopped at a fixture scope error because it tried
Read-required credential inspection with a record-read-only identity. That
failed report remains retained. The corrected complete run used the existing
Read-capable administrator for credential inspection and kept the scoped
survivor for exact message recovery and the native denial controls.

This rehearsal covers manual database promotion and local retained authorities
on one hosted machine. Independent hardware, automatic failover, retained
checkpoint replication and whole-service recovery objectives require separate
evidence. The workflow retains failed controls, exact executable hashes and
individual HTTP outcomes. A completed receipt establishes its actual result.
## Native checkpoint withdrawal follow-up

The native floor now requires Linux atomic existing-target publication. Normal
open requires the original regular lease file and never creates a missing lease.
The held descriptor must still match the named lease after database work. Floor
reads use a bounded, no-follow file handle and reject symlinks and non-files.
Every completed transaction rechecks the retained floor before returning its
result. Publication exchanges two existing names and cannot recreate a floor
withdrawn while SQL was in flight. Temporary files are synchronized and cleaned.
Explicit initial enrollment uses publication that refuses an existing target.

The follow-up at revision e806924 passed 86 backend assertions and 74 two-API
assertions. An actual PostgreSQL update waited while the test removed either
the authority floor or its lease. Both calls refused acknowledgment, the
withdrawn file stayed absent, and restoring the original authority recovered
the exact original ciphertext. The run also passed 239 keystore and 149 API
tests, with two existing keystore tests ignored. [Workflow and raw evidence](https://github.com/mrcord77/citadel-v3/actions/runs/49313947528)
