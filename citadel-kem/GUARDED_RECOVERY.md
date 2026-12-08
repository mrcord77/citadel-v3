# Guarded recovery and tenant record migration

Current implementation and deployment status is recorded in the
[upgrade register](UPGRADE_STATUS.md). The [invoice recovery rehearsal](hqc/INVOICE_REHEARSAL.md)
combines provider outages, project migration, restored credentials, signing
identities and complete service restart. This document retains the detailed
protocol and command boundary for its workflow.


## Provision a guarded X-Wing version

Place the local authority and the witness on distinct durable Linux filesystems supporting directory fsync, flock, hard links and atomic no-replace rename. Keep the witness in a separately administered retention and recovery domain. Restoring two volumes together can roll back both copies of a decision. Protect the paths and their ancestors from workload writes. Give the provider read access to its seed and lifecycle state. Reserve enrollment and disable permissions for an operator.

The example assumes existing operator-controlled directories, a private seed directory, and a new witness. Initialize each witness once. Use the same retained witness for subsequent versions.

```sh
umask 077
citadel-kem init-witness "$WITNESS"
( set -C; citadel-kem generate-guarded xwing "$WITNESS" > "$PRIVATE/new.seed" )
version=$(citadel-kem enroll-guarded xwing "$PRIVATE/new.seed" "$AUTHORITY" "$WITNESS")
```

Deliver the file as an owner-private runtime credential. Provision the provider listener as in the [KEM operating guide](README.md), using the following socket-activated service command. Bind its public fingerprint to the trusted Citadel domain and logical key. [Tenant record configuration](TENANT_RECORDS.md)

```sh
citadel-kem serve-guarded xwing "$PRIVATE/new.seed" "$AUTHORITY" "$CLIENT_UID" "$WITNESS"
```

The guarded seed binds a randomly provisioned witness identity. Enrollment publishes role-specific version slots, witness first. Every authorized public-key retrieval and decapsulation checks both active slots under shared locks. A disable takes the witness's exclusive lock and removes and syncs its active marker before clearing the local slot. Requests denied by either store return no key material. This profile needs a fresh version. Existing single-authority versions keep their original restore semantics until their records are migrated.

For emergency disable, use `citadel-kem disable-guarded AUTHORITY VERSION WITNESS`. The command acknowledges only after both updates are durable. A crash or a local error after the witness update already makes the version unusable. Retry the same command to complete cleanup. A missing witness prohibits acknowledgement. Check the result and retry after recovery. Never initialize a replacement witness to clear a restore error. Loss of the only current witness can mean permanent loss of availability.

## Migrate application records

Use `POST /api/v2/records/{record_id}/migrate` with JSON fields `destination_key_id`, `blob`, `aad` and `context`. The source can be v1 or v2. Provision a fresh logical key and pinned destination binding in the same domain. The server requires both record scopes, opens the source under its original key and purpose, writes the destination and reads it back. Only a verified replacement blob leaves the server.

For the example SQLite schema, supply an HTTPS `CITADEL_API_URL` and a scoped `CITADEL_API_KEY`. Keep IDs stable and have every writer increment the revision.

```sh
python3 examples/migrate_records_sqlite.py records.sqlite "$NEW_LOGICAL_KEY" --tenant-records --limit 100
```

Rerun after interruption or a conflict. Updates compare the original revision, and completed rows are skipped. A bounded invocation can leave more rows. Run a final sweep after fencing writers. Migrate an offline copy of each retained backup, verify it, and replace the inventory entry only through the operator's normal retention procedure.

## Planned retirement

Fence old writers, imports and restore automation, including jobs that could republish old ciphertext after the scan. Register every retained record database. Use immutable, standalone SQLite backups and trusted SHA-256 digests. Retain the enrollment history and the separate current witness. Example inventory (paths relative to the inventory file):

```json
{"live":"records.sqlite","backups":[{"path":"archive.sqlite","sha256":"<trusted 64-digit digest>"}]}
```

```sh
python3 examples/retire_tenant_provider.py inventory.json "$OLD_LOGICAL_KEY" "$OLD_PROVIDER_VERSION" /path/to/citadel-kem "$OLD_AUTHORITY" "$WITNESS"
```

The tool holds a write reservation on the live SQLite database through disable and scans verified copies of the registered snapshots. A reference to either retirement target, missing input, malformed record or checksum mismatch stops retirement. Inventory completeness is an operator responsibility. The action disables the **provider version**. Citadel logical-key revocation uses the existing key-management API. Old seeds, backups and logical keys are never deleted by this tool.

## Deployment sign-off

1. Record the release binary hashes, storage arrangement, witness custodian, expected concurrency, acceptable p95 latency, minimum throughput and recovery-time objective for the intended deployment.
2. With synthetic control records, run the guarded exercise below. It kills a batch worker, races an edit, tests retained backup references, boots fresh services against stale local authority state and verifies scope and key denials. Keep audit JSON in a separate operator-controlled log destination.
3. On a disposable host with the existing QEMU lab configuration, run the full provider-disk rollback rehearsal. It creates two ext4 images, captures the active provider disk, kills QEMU after the disable acknowledgement, restores that disk, and checks both the disabled and active key on a third boot.
4. Have a second operator repeat the restore from the retained materials, verify exact active plaintext and expected denials, and record the outage duration. Repeat the load measurement on the intended topology against the thresholds agreed in step 1.

```sh
sudo env CITADEL_QUAL_METRICS=/operator/capacity.json CITADEL_QUAL_AUDIT=/operator/audit.json \
  python3 scripts/security/tenant_kem_records.py /path/to/citadel-api /path/to/citadel-kem --guarded
CITADEL_KEM_VM_CASE=guarded bash citadel-kem/interop/vm.sh PROVIDER API
VIRTIO_BLK_MODULE=/path/to/virtio_blk.ko bash citadel-kem/interop/guarded_power.sh PROVIDER INDEPENDENT_RUST_CLIENT
```

The fixture uses temporary storage and requires distinct filesystems for the fixture authority and /dev/shm witness. The capacity exercise runs 24 exact-message reads per session in order 1,4,4,1,1,4 concurrent clients. For sustained windows set CITADEL_QUAL_SECONDS to the number of seconds per session. The fixture defaults to 20 rate-limit tokens per second and a burst of 2,000. Set CITADEL_QUAL_RATE_RPS explicitly for a capacity run above that limit and report its value. It records raw latencies and nearest-rank p95. Application read/write/migration logs identify the authenticated credential ID, trusted key/domain/version mapping, operation and result. Provider disable logs include the operator UID, version and acknowledgement result. Provision independent log retention before production use. Local VM and hosted CI outcomes do not establish production service levels or independent human review.

## Catalog-based planned retirement

For retirement across application and key stores use `examples/provider_inventory.py`. Its default operation produces a JSON report. It compares the application's inventory against an independently maintained catalog of retained databases, resolves record keys through the logical hierarchy, and checks actual wrapping key IDs and versions from file-keystore snapshots. Decrypt checks use the trusted HTTPS API and a record-read credential as documented above. Use a fenced, trusted operator host.

Example catalog with paths relative to the catalog file:

```json
{
  "format": "citadel-provider-inventory-v1",
  "applications": [{
    "name": "billing",
    "live": "live.sqlite",
    "retained": ["recovery/nightly.sqlite"],
    "inventory": "sqlite-inventory.json",
    "keys": {"path": "global-key-list.json", "sha256": "<digest>"},
    "bindings": {"path": "active-kem-bindings.json", "sha256": "<digest>"},
    "cold_key_archives": [],
    "key_stores": [
      {"path": "live-wrapping.json", "sha256": "<digest>"},
      {"path": "nightly-wrapping.json", "sha256": "<digest>"}
    ]
  }]
}
```

Use a global administrator to export the public `GET /api/keys` list. For each fenced keystore run `python3 examples/export_wrapping_inventory.py KEY_JSON_DIRECTORY > wrapping.json` on the custody host. The export contains only IDs, versions and wrapping modes. The first pin in key_stores identifies the live export. Include an export of every retained keystore. Build the catalog from the operational retention and application registries. Pin the actual configuration loaded by each service after its cutover. Freeze configuration, membership, restores and external writes through the final disable. The tool cannot prove completeness outside those registries.

```sh
python3 examples/provider_inventory.py catalog.json "$OLD_LOGICAL_KEY" "$OLD_PROVIDER_VERSION"
```

Exit 0 means no references in the declared catalog, 1 means dependencies, and 2 means coverage or verification failed. A remaining writer binding blocks planned retirement even after the final record migrates. For an approved cutover, repeat the command with `--disable BINARY AUTHORITY WITNESS`. It rechecks the catalog and holds live SQLite write reservations through the guarded disable. Archive files and keystore exports must remain independently retained and immutable. Rehearse on disposable data first. Keep each API instance's local audit directory exclusive to that instance.

The tool inventories master-wrapped versions, Citadel parent envelopes, and converted live KEKs with both provider pins. Unsupported key material, missing wrapping versions or undetermined ancestry stop the scan.

### Dual-provider cold KEK archives

For a cold copy of one encrypted KeyEncrypting metadata file (all versions), provision a dual-policy record key in a separate recovery service. Its root, credentials and both authorities must be recoverable without the archived source hierarchy. The rehearsal uses two different roots and master keys. The tool checks the returned record format and destination ID and reads back every byte before publishing an archive. Supply a trusted recovery HTTPS origin and a credential with record-write and record-read scopes for creation; restore needs record-read.

```sh
python3 examples/archive_wrapping_key.py protect "$RECOVERY_DEK" "$COLD_KEY_FILE" "$NEW_ARCHIVE"
python3 examples/archive_wrapping_key.py restore "$TRUSTED_ARCHIVE_SHA256" "$NEW_ARCHIVE" "$NEW_PRIVATE_DESTINATION"
```

Retain the printed SHA-256 through a separate trusted channel. Use a private operator-controlled output directory. Restore creates a fresh owner-private file. Install it offline with the original service ownership and keep the source master, parent hierarchy, current revocation state and witnesses available for the normal service restart. Catalog each archive under the recovery application in `cold_key_archives` using its path and SHA-256. Include the source wrapping inventory for transitive ancestors. The catalog opens and checks every archived chunk and accounts for both recovery providers.

This procedure adds dual control to registered cold copies. Existing online KEKs, original files, independent snapshots and alternate copies retain their previous protection. Only previously wrapped or destroyed KEK material is accepted. A verified archive is published atomically under a new name. The operation does not erase or replace originals.

### Live custody of a project KEK

The opt-in Linux x86-64 `hqc-records` API can require two pinned providers each time the keystore unwraps a project KEK. The on-disk object contains the two version identifiers and authenticated encrypted material. Its payload protects the original Citadel domain-wrapped envelope. The authenticated context binds the suite, domain, KEK ID and version, domain wrapping key and version, and both provider versions. Public key operations have different availability requirements from private unwraps.

Prepare an operator-owned absolute manifest in the same JSON array format as `CITADEL_KEM_BINDINGS`, using the **project KEK ID** as `key_id`, its domain parent as `domain`, and both provider endpoints. Set `CITADEL_KEK_BINDINGS` to this file. The two manifests serve distinct purposes. Retain the KEK manifest independently of the source store. Take a trusted offline snapshot, fence every writer, stop the source API, and run the following with the service identity and its ordinary store, master and revocation configuration:

```sh
citadel-api --migrate-live-keks
```

Conversion pauses on an error. Each KEK is replaced as a unit after verifying every surviving historical version. Rerun the same command after fixing the cause. Restart the API with the same live KEK policy. Test reads of old and new records and verify the expected denial with either provider disabled on a disposable copy. A missing binding cannot open an already converted parent. Keep the independently retained binding enabled when restoring older stores so legacy material under that ID is refused. Restoring both old data and old policy would revert the protection.

In the retirement catalog, pin the live manifest as `live_kek_bindings` alongside the record bindings. Regenerate all wrapping inventories. Each protected KEK version references both authorities. Include alternate stores and pre-conversion archives in the external retention registry. This profile currently supports project KEKs directly below domains. Root and domain master-key custody use separate mechanisms. Keep the current providers and tested backup material until all dependencies have been accounted for.

To change a converted KEK's provider pair, fence the source again. Supply the destination manifest in `CITADEL_KEK_BINDINGS` and the previous manifest in `CITADEL_KEK_PREVIOUS_BINDINGS`, then run `citadel-api --migrate-live-keks`. Both manifests must cover the same KEK IDs and each migrated version must match a known pair. Conversion requires the previous pair to open each old envelope and the destination pair to verify its replacement. On retry, versions already on the destination are verified using only the destination. The server uses only the destination manifest for ordinary reads. Convert offline copies of every retained source store before withdrawing an authority. Keep the retirement fence until the inventory and a fresh restore confirm the old pins are no longer required.

### Two-person approval for activating custody bindings

On an enrolled Linux file store, the HQC API checks two distinct custodian accounts before server startup or offline live-KEK migration. Both must approve the same SHA-256 digest. The digest covers the canonical store path, the action (`serve` or `migrate`), and the presence and exact bytes of the record, live KEK and previous KEK manifests in that order. The process consumes the manifest bytes it checked. Changing even whitespace requires fresh approval. A migration receipt cannot start the API.

Provision this on a fenced store. Use a fixed absolute store path under a root-owned directory that the service and custodians cannot rename or write. Give the service and both custodians separate, unprivileged Linux identities. Only the service needs the master key or access to store contents. For example, for an existing store at `/srv/citadel/data`, run the following once as the provisioning administrator. The first command must succeed on a fresh directory before creating the slots.

```sh
(
  set -eu
  cd /srv/citadel
  mkdir -m 0755 data.custody
  install -m 0644 -o custodian_a /dev/null data.custody/first
  install -m 0644 -o custodian_b /dev/null data.custody/second
)
```

Set `CITADEL_REQUIRE_CUSTODY_APPROVAL=1` in the root-managed service **and offline migration** configuration. This rejects loss of the enrollment directory during restore. Keep the directory and receipts outside backups that can roll the data store back. On an alternate host, provision the directory anew and approve that deployment through the recovery procedure.

1. Fence writers and stop all serving workers before changing policy. Give both custodians the public manifest settings and `CITADEL_DATA_DIR`. Each runs `citadel-api --custody-proposal migrate` independently and reviews the displayed store, action, key and domain IDs, provider versions and endpoints against the intended deployment.
2. Each custodian runs `citadel-api --approve-custody DIGEST` as their own account with the same store path. The command updates only that account's receipt. A mismatch blocks activation, including while the two updates are in progress.
3. Run the offline migration under the service identity. Remove the previous manifest setting, then repeat the independent review and approval for `serve`. Start the service and read a retained record with its intended tenant credential. A receipt stays effective for the same configuration until replaced. Retire old workers before treating a withdrawal as effective.

This gate controls binding activation on the enrolled API. It does not enforce two-person control of Linux root, service-unit configuration, backup copying, provider administration or binary deployment. Root can replace the binary or receipts. The receipts are local OS permissions, not signatures or a historical approval journal. A second host under independent administration and a trusted restore process are separate deployment requirements for protection against one infrastructure administrator.

### Fresh approval from two offline authorities

The experimental external approval profile adds a fresh two-signature challenge to the local activation gate above. It applies before the enrolled Linux HQC API can serve or migrate live KEKs. It is suitable for a supervised restart or a fenced restore. Restart automation must have an approval relay and access to both operators.

1. On each of two independently administered Unix machines, build `cargo build --locked --release -p citadel-signer --bin citadel-custodian`. In a private directory run `citadel-custodian keygen authority.seed > authority.pub.hex` with a **new** seed path. Transfer only the public hex line over an authenticated provisioning channel. Protect and back up each private seed separately. Custodians must check the deployed public key fingerprints through trusted channels.
2. Generate one random 32-byte deployment identifier, encode it in lowercase hex, and register it independently with both custodians. In the root-controlled custody directory create a root-owned, read-only-to-operators `external.json` containing `{"deployment":"<64 lowercase hex>","public_keys":["<first public key hex>","<second public key hex>"]}`. Set `CITADEL_REQUIRE_CUSTODY_APPROVAL=external` for both the server and offline migration so missing pins cannot silently revert to local-only approvals.
3. Review the store, action, domain and key IDs, provider pins and endpoints from the custody proposal. Each operator must determine the expected digest independently of the incoming challenge. Set the local receipts as above. An operator who accepts the digest supplied by the relay without comparing it to their approved configuration would authorize whatever the relay requests.
4. Launch the API or offline migration under the service identity with a supervised stdin pipe. On stdout the process emits a line starting with `CITADEL_CUSTODY_CHALLENGE `. Send only its JSON suffix to each authority. On each authority run the following using the **locally trusted** deployment identifier and reviewed digest:

   ```sh
   citadel-custodian sign authority.seed "$TRUSTED_DEPLOYMENT" "$APPROVED_DIGEST" < challenge.json > response.hex
   ```

   Return the two hex lines, in enrollment order, to **the same process** through its stdin pipe within five minutes. Use a pipe, since a signature exceeds common terminal line-length limits. The relay carries public material and signatures. All private signing operations stay with the custodians.
5. Every launch creates a new challenge. After approval, verify the actual tenant read under the intended live policy. If an operator refuses or is unavailable, stop the attempt and keep the data fenced. To change authority keys, independently verify both new fingerprints and fence the service while reprovisioning the trust file. The current implementation trusts the provisioning administrator for enrollment and rotation.

The signature covers a fixed protocol label, deployment ID, proposal digest and 256-bit random nonce. The API verifies both distinct ML-DSA-65 keys and checks the local receipts again before proceeding. Keep enrollment, the required-profile setting and trusted binaries outside the recovery image that an ordinary store restore can roll back. Existing workers keep their activated policy. A VM memory snapshot can capture a running verifier; restrict hypervisor snapshot and rollback privileges separately.

This profile separates the **approval secrets**. It leaves the API host administrator, verifier binary, provider hosts and enrollment authority in the trusted computing base. Applications needing protection even from a malicious API root must enforce key release at independently administered providers. Each real custodian also needs a separate operator, credentials, backup path and recovery authority. The isolated guest rehearsal exercises two kernels on one physical machine.

### Provider-side release of one KEM ciphertext

The experimental Linux `-release` commands provision a provider credential that requires **two ML-DSA-65 signatures for each allowed ciphertext**. The provider checks the lease on every private decapsulation, after checking the actual client UID, active version and independent revocation witness. Public-key retrieval and new encryption can proceed without a lease. An authorized caller can reuse a lease for the same ciphertext until withdrawal, provider disable or expiry. A missing, unreadable, malformed or expired lease denies release. The time window is 1 to 900 seconds using the provider's UTC Unix clock, with the end second excluded.

1. Follow the guarded provider procedure with new credentials, using `generate-release`, `enroll-release` and `serve-release` in place of their guarded counterparts. They take the same arguments. Supply an **absolute** witness path on a separately retained filesystem. The new seed format prevents loading the credential with ordinary or guarded serving commands. Continue to use `disable-guarded` for durable version retirement. Existing credentials keep their original behavior. Provision both provider components for a dual-policy record.
2. For each version install a root-owned JSON file at `WITNESS/VERSION/release-keys.json`, with content `{"public_keys":["<first public key in lowercase hex>","<second public key in lowercase hex>"]}`. Use two distinct custodian keys obtained through independent trusted enrollment, as in the offline-authority procedure above. Protect the pins, witness and provider executable from the API administrator. Keep all path components root-controlled and keep private signing seeds off the API host. Pin replacement is a trusted provider-administrator operation.
3. For a new record, retain the `citadel-xwing-ciphertext-sha256` and (for dual records) `citadel-hqc-ciphertext-sha256` HTTP write-response headers in an independently protected catalog along with the tenant, record identity, provider versions and approval purpose. The JSON record body is unchanged. Each provider recomputes its digest from the actual bytes it receives for decapsulation. Operators need a trusted association between that digest and the intended record. A digest suggested solely by a compromised API is insufficient. Historical records without a trusted mapping require a separate inventory or re-encryption procedure.
4. For **each provider**, both custodians review that provider's witness ID, version and ciphertext digest and the same explicit start/end Unix seconds. Each runs the offline command on their own machine. Send each signature to the appropriate provider administrator.

   ```sh
   citadel-custodian sign-release authority.seed "$WITNESS_ID" "$VERSION" "$DIGEST" "$START" "$END" > response.hex
   ```

   The administrator installs or withdraws the lease on the witness host using the commands below. Publication takes a lock, atomically replaces the lease and syncs the relevant directories. The provider verifies the signatures when handling a private request. Incorrect signatures can be published and will deny that request. Withdrawal waits for current releases holding the witness lock.

   ```sh
   python3 citadel-kem/hqc/release_lease.py publish "$WITNESS" "$VERSION" "$DIGEST" "$START" "$END" first.hex second.hex
   python3 citadel-kem/hqc/release_lease.py withdraw "$WITNESS" "$VERSION" "$DIGEST"
   ```

The signed bytes are the ASCII label `citadel-kem-release-v1`, a zero byte, then the witness ID, provider version, lowercase ciphertext SHA-256, decimal start and decimal end. Each field ends in one LF. This signature has a separate purpose from an API activation approval. The provider grants release to its configured Unix client identity. During a valid lease that client can use the approved component secret. Revoking a lease cannot recall a previously delivered secret. Withdrawing the file blocks subsequent releases, but a trusted witness administrator could republish a still-valid signed lease. Prevent clock rollback and retain witness state separately from provider restores.

The normal single-call migration verifies its newly generated destination packet immediately. A destination using mandatory ciphertext leases requires an approval step between writing and verifying the replacement. Use the staged record migration below for these destinations. For a live project KEK on a mandatory-lease destination, use the separate offline preparation and commit commands. [Staged live project-key migration](STAGED_LIVE_KEK.md)

The provider accepts connections from a supervisor-owned Unix socket. The TLS link below connects that socket to a remote API host. The separate-kernel test uses a serial bridge with fixed data-plane routes to a network-disabled QEMU provider guest. Fixture enrollment, lease publication and restore use a separate test-controller interface which the API cannot call through those routes. Deploy the [request approval workflow](REQUEST_APPROVAL.md) with an authoritative business catalog. Independent physical infrastructure, catalog ownership and independent administration remain deployment work.

### Connecting the API and provider hosts

Deploy one pair of links per provider endpoint. The API manifest continues to pin the provider key version and points to the **client link's local Unix socket**. The server link connects only to its configured provider socket. Both links use the same Linux `citadel-kem` executable. The links require TLS 1.3 with X25519MLKEM768 key exchange and the application protocol `citadel-kem/1`. Both peers present a certificate that chains to the specified CA and exactly matches the other side's pinned SHA-256 fingerprint. The client additionally verifies the server DNS name. The rehearsal used ECDSA certificate authentication.

Provision separate private keys on the two hosts, a server certificate with the expected DNS SAN and serverAuth usage, and a client certificate with clientAuth usage. Supply a CA bundle dedicated to the link. Exchange and verify leaf fingerprints through the deployment's trusted enrollment channel. Compute a leaf fingerprint over the DER certificate, for example with `openssl x509 -in server.pem -outform DER | sha256sum`. The two halves below use the other half's fingerprint.

| Host | Supervisor-owned listener, inherited as fd 3 | Service command |
| --- | --- | --- |
| API | Unix stream, e.g. `/run/citadel/link-xwing.sock` | `citadel-kem link-client provider.example:15443 ca.pem client.pem client.key SERVER_CERT_SHA256 provider.example API_UID` |
| Provider | TCP stream on the provider's designated address and port | `citadel-kem link-server /run/citadel/provider-xwing.sock ca.pem server.pem server.key CLIENT_CERT_SHA256` |

For systemd use a socket unit with `ListenStream=` and `Accept=no` for each link. Run the link as a dedicated non-root identity and give it read access to its own private key. Use absolute credential paths in the unit. Restrict the API-side socket to the API service and configure its numeric UID in `link-client`. Configure `serve-release` to accept the **provider-side link's numeric UID**. Keep socket directories, manifests, executable paths and the link service configuration under their respective administrators' control. Make the TCP listener reachable from the API network. Keep signer seeds, witness management and provider administration on separate paths.

A failed peer, hostname, group, or certificate check stops forwarding. Upstream provider authorization and ciphertext leases still apply to every private operation. Connections have a four-second setup budget, a fifteen-second lifetime and a maximum of 128 in flight per link. The API's existing provider timeout also applies. Provision both clocks correctly before enabling a newly issued certificate. For certificate replacement, fence the route, update both certificate/pin configurations and restart both links, then verify a real read. Pin changes require a new process. This profile does not implement a certificate issuer, automatic renewal or online revocation checking.

### Pausing tenant record migration for approvals

As with normal migration, the credential needs both record-read and record-write within the same domain. A prepared candidate can be stored safely while the application continues to serve its original record.

1. POST the ordinary v2 migration body to `/api/v2/records/RECORD_ID/migrate/prepare`. HTTP 202 returns an encrypted candidate and the two ciphertext digest headers. Save the candidate, source revision, destination key and digest receipts together. Keep the live row pointing to the source.
2. Through the independent approval channel, review the record identity, source revision, destination, provider versions and both component digests. Issue and publish leases for those exact digests on their respective provider witnesses.
3. POST the same source, AAD, context and destination to `/api/v2/records/RECORD_ID/migrate`, adding the prepared blob as `candidate`. Citadel rechecks authorization and source availability, reads the candidate under the current destination bindings, and compares the two plaintexts internally. HTTP 200 returns the verified encrypted candidate. The original single-call route continues to generate and verify its own candidate when the field is absent.
4. Commit the returned candidate using an application-side compare-and-swap against the source revision. On a concurrent edit, prepare the new revision and review its new ciphertext identifiers. A failed verification leaves the active row and its revision intact. Both source and destination providers must be available and authorized at verification time.

The SQLite adapter uses the existing `records(id, revision, blob, aad, context)` schema. Each application writer must increment revision on every edit, and IDs must never be reused. Set `CITADEL_API_URL` to a trusted HTTPS origin and `CITADEL_API_KEY` to a scoped migration credential. Use a trusted application database. Run:

```sh
python3 examples/staged_record_migration.py prepare app.sqlite invoice-17 DESTINATION_KEY_ID
# Review the returned targets and install the two provider leases.
python3 examples/staged_record_migration.py commit app.sqlite invoice-17 DESTINATION_KEY_ID
```

Repeated preparation for the same destination/revision returns the persisted targets. A verified commit updates the row and removes the pending stage in one SQLite transaction. A repeat after success verifies the current destination ciphertext. The helper is for tenant records migrating into a dual-provider destination. Project KEKs use the separate [staged live KEK migration commands](STAGED_LIVE_KEK.md).

### Request-bound offline publication

The [request approval workflow](REQUEST_APPROVAL.md) provides an offline signer,
two context receipts, a protected publisher and a trusted SQLite request exporter.
Use it to bind the reviewed deployment, tenant, object, revision, source hash,
operation and destination to both exact provider targets. The protected publisher
verifies both complete request signatures and all component signatures before
installing a lease. Its request catalog belongs to the independent application
approval channel. Establishing truthful ciphertext mappings when the writer is
compromised remains a deployment requirement described in that document.
