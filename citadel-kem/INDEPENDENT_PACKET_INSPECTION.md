# Independent packet inspection prerequisite

Current implementation and deployment status is recorded in the
[upgrade register](UPGRADE_STATUS.md). The [invoice recovery rehearsal](hqc/INVOICE_REHEARSAL.md)
combines provider outages, project migration, restored credentials, signing
identities and complete service restart. This document retains the detailed
protocol and command boundary for its workflow.


This source review was performed on 2026-12-08 against the experimental dual-provider branch. It distinguishes an existing authorized migration check from an independently administered packet inspector.

## Implemented checks

The Rust migration commit reads and authorizes the source, opens the destination candidate through the configured bindings and current provider leases, and compares their plaintexts. See citadel-api/src/kem_records.rs, convert. The SQLite adapter compares its source snapshot during preparation and uses a revision and content comparison when committing.

The request exporter reads the current source and pending stage in one transaction and hashes the actual source blob. It takes destination KEM component digests from the pending stage. Those digests originated in the API write-response headers. The request signer checks its locally approved request against the proposal. The publisher verifies two complete request signatures and four provider lease signatures before publication. These checks preserve a reviewed mapping whose origin is trusted.

## What packet inspection needs

The actual X-Wing and HQC ciphertexts are inside the encrypted protected_key field of the destination record. They are not directly visible in the application database. An inspector must authenticate and open that field to obtain the component ciphertexts it will hash. The existing operation is Keystore::decrypt_authorized_for with CiphertextPurpose::DualProviderRecord, the destination key and domain, and the binding-derived AAD containing record identity, provider versions, AAD and context. The packet has 1,120 X-Wing ciphertext bytes, 4,433 HQC ciphertext bytes and 60 wrapped-key bytes.

Opening this outer envelope requires the destination record private-key hierarchy and ExternalMaster access. If that hierarchy includes dual-provider live project KEKs, their release path must also be available. Packet inspection does not need the record's own component decapsulation results. It does need the existing authority to unwrap the destination record key.

The offline ML-DSA signing seeds and pinned public keys do not confer that decrypt authority. The current approved request and publisher hosts have no enrolled independent destination-key read authority. Giving one of those hosts the root key or private hierarchy would grant additional powers and export secret material. Calling the same API for a digest check continues to trust the writer whose report is under review.

## Feasible deployment choices

A trusted custody administrator can run a separately reviewed read-only inspector on the custody host using keys that administrator already controls. The writer process must be stopped or fenced, and the source, pending candidate and approved business request must be pinned in an independently protected snapshot. The inspector can authenticate the outer packet, hash both actual component ciphertexts, and compare them against the approved request before either lease is published. This protects against an ordinary compromised writer process when the custody host administrator, binary and snapshot remain trusted.

Protection against a compromised custody-host administrator requires an independently administered host or existing independent cryptographic unwrap service. Its approved read authority, destination hierarchy recovery, live-KEK provider access, binary provenance and snapshot transfer must be provisioned explicitly. Existing virtual machines can rehearse that topology, but the host administrator can control both guests. Separate guest kernels alone do not establish independent administration.

The inspection result must cover the deployment, tenant, record identity, current source revision and source-blob digest, destination key, candidate digest, actual component hashes, provider versions and witnesses, and approval window. The trusted application catalog supplies business identity. The inspector establishes correspondence between the authenticated candidate and actual component hashes. The normal migration commit still checks that the candidate plaintext equals the authorized source plaintext.

## Implemented opt-in local inspector

Build the standalone binary with cargo build -p citadel-keystore --bin citadel-inspect-record. Run citadel-inspect-record ROOT_KEY_FILE KEY_SNAPSHOT_DIRECTORY with the trusted input JSON on stdin. Use the service identity already entitled to load this custody file. The command reads encrypted key metadata into an in-memory backend and invokes the normal authorized decrypt boundary. It does not use the production file backend, write recovered secrets, contact KEM providers or alter the snapshot files. It returns only public business context, canonical candidate SHA-256, provider versions and hashes of the two actual ciphertext components.

The input contains deployment, tenant, record_id, revision, source_sha256, destination_key_id, domain, aad, context and candidate. Obtain these values directly from the trusted application catalog and current pending stage, using the exporter's inspector integration. The domain must come from independently trusted binding configuration. The source digest and business identity are assertions from that catalog. The inspector authenticates the encrypted packet under the expected domain, destination key, provider versions, record ID, AAD and context. It does not independently recover the source plaintext or authenticate the application payload with the inner data key. Candidate SHA-256 covers the entire candidate, including payload, so the exporter binds the inspection result to the exact candidate it supplied. The ordinary Rust migration commit subsequently verifies complete source and destination plaintext equality after leases are granted.

The inspector requires a fresh custody snapshot. For a history-bound snapshot it requires the matching currently retained revocation/checkpoint authority through CITADEL_REVOCATION_DIR and CITADEL_CHECKPOINT_DIR. An existing authority lock is mandatory, preventing the inspection from creating one. Snapshot state conflicting with retained revocation requests is rejected. A revoked or destroyed destination fails the normal operation checks. Use a controlled, current disposable snapshot of the keys and authority when running an offline inspection. The tool cannot establish that an operator supplied the newest snapshot independently of its protected recovery process.

A hierarchy containing live dual-provider protected project KEKs is unsupported by this standalone inspector. It fails closed because the inspector deliberately has no provider recovery adapter. Enabling that deployment requires an independently approved provider-access path for the inspector. An unavailable original custody key, missing hierarchy, wrong domain, wrong record purpose, malformed packet or authentication failure also prevents a report.

This tool uses custody authority that its operator already holds and exposes no secret export interface. Independent read-authority provisioning and deployment approval remain prerequisites for protection against a compromised custody-host administrator. A trusted inspector on the same administered host addresses the ordinary compromised writer process within the stated host-trust boundary.

## Local inspector checks

The standalone inspector test generates a complete wrapping hierarchy and a real
authenticated outer record envelope. Its inner component buffers are deterministic
test data. It recovers and hashes those exact bytes, checks the canonical complete
candidate hash, and verifies that snapshot files remain byte-for-byte unchanged.
The joined SQLite exporter test rejects a forged API digest and changed AAD,
context and provider version. Additional CLI checks reject changed record,
destination and domain, corrupted ciphertext, revoked and destroyed destination
keys, and a missing authority for a bound snapshot. A matching retained authority
allows inspection; a retained revoke request against stale active metadata denies
it. The test does not decapsulate its synthetic component buffers or establish
payload plaintext equality.

Run cargo test -p citadel-keystore --test record_inspection -- --nocapture.
The joined test and clippy with -D warnings passed on 2026-12-08. Raw output is
in /home/andre/citadel-custody-20261208/inspection-functional.log and
inspection-clippy.log.

## Inspection through an existing live project KEK

The Linux `hqc-records` API also supplies an offline inspection entry point for a
hierarchy that already uses live two-provider project KEKs. Run the trusted API
executable as the existing custody service identity with its existing
`CITADEL_PROFILE=local-pilot`, `CITADEL_ROOT_KEY_FILE`, record/live binding
manifests and provider access. Set `CITADEL_DATA_DIR` to a sealed custody snapshot.

```sh
citadel-api --inspect-record < trusted-inspection-input.json
```

The snapshot root, its `keys` directory, every metadata file and the existing
`live-kek-migration.lock` must be root-controlled and prevent service writes.
Copy and seal the snapshot as its trusted custody administrator while writers
are fenced. Retain the existing file root-key custody configuration. The tool
opens the existing lock read-only, loads metadata into an in-memory backend and
uses an in-memory audit sink. It creates no replay, key, audit or lock files in
the snapshot. It applies the normal serving custody proposal and approvals to
the snapshot path and exact manifest bytes. An enrolled snapshot therefore needs
current approvals for that exact serving proposal.

The API attaches its existing live KEK recovery adapter to the same authorized
inspection operation. Project-key provider identity checks, exact binding pins,
current ciphertext leases and current witnesses apply to hierarchy recovery.
The inspector issues no grant and enrolls no new identity. An existing provider
ACL must already authorize its caller. The record's own component ciphertexts
are hashed after their outer envelope authenticates. Their private decapsulation
results are unnecessary for this inspection, so those record leases can remain
withheld until the request has been reviewed. Missing project-key authorization
or an unavailable project-key witness prevents the report.

For an externally enrolled snapshot, keep the input separate from the normal
custody response stream.

```sh
citadel-api --inspect-record /absolute/private/trusted-inspection-input.json
```

The input file must be a private regular file owned by root or the running
operator, with one link and no group/other permissions. The API opens it without
following a final symlink and pins its bounded contents before issuing the
existing external custody challenge. Relay that public nonce challenge to the
two existing offline custodians, then relay their signatures to stdin as with
normal API activation. The existing verifier checks deployment, serving
proposal, fresh nonce, both distinct signatures and both local approval slots.
The exporter supports explicitly supplied custody input/output descriptors for
this relay. It signs no response and requires the existing operator approval
channel. A missing response, replayed response or single signer prevents a
verified report.

The joined real-provider fixture is `citadel-kem/hqc/staged_live_kek.py`. It checks
both actual component hashes for a dual record under an already protected live
project KEK. The record remains unreadable while its own leases are absent.
After authenticated inspection and request-bound publication, its exact message
reads back. The fixture also rejects missing project-key leases, witness outage,
missing activation approvals, writable snapshot metadata and service-owned
snapshot metadata. It hashes the snapshot before and after the exercise and
requires identical file contents. External enrollment runs two successful fresh
challenges around replay, one-signer and missing-second-response denials. Its
retained evidence includes the public challenges, responses, pins and reports.

This profile reuses the configured custody authority. Its trust boundary includes
the snapshot administrator, existing root-key custody, inspected executable,
provider administrators and independent application catalog. Independent physical
administration remains deployment qualification work.
