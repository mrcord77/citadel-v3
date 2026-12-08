# Independent packet inspection prerequisite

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
