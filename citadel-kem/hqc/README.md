# Experimental HQC custody and cross-family migration

The optional x86-64 Linux build serves one HQC-1 v5.1 key version using the existing authorized Unix socket and guarded recovery operations. Build with Bash, Go, CMake and a C compiler. Supply a new, operator-controlled build directory. The source build pins the upstream Git object and the KAT file digest. Existing commands accept the version-specific algorithm name `hqc-1-v5.1`. The standard Go build continues to expose the original three algorithms.

The [invoice rehearsal](INVOICE_REHEARSAL.md) exercises provider loss, cold restore and fresh approvals for a migrated project. The [upgrade register](../UPGRADE_STATUS.md) identifies the remaining deployment gates.

From `citadel-kem`:

```sh
hqc/build.sh /tmp/hqc-build
cargo build --locked --manifest-path interop/Cargo.toml
cargo build --locked --manifest-path ../Cargo.toml -p citadel-api
cargo build --locked --manifest-path ../Cargo.toml -p citadel-envelope --features experimental-hqc-records --example hqc-wrapping-interop
npm --prefix hqc ci --ignore-scripts
sudo env PATH="$PATH" python3 interop/check.py /tmp/hqc-build/citadel-kem hqc/client.mjs --hqc
sudo env PATH="$PATH" python3 hqc/dual_custody.py /tmp/hqc-build/citadel-kem interop/target/debug/citadel-kem-independent-client hqc/client.mjs
sudo env PATH="$PATH" python3 hqc/migration_trial.py /tmp/hqc-build/citadel-kem interop/target/debug/citadel-kem-independent-client hqc/client.mjs ../target/debug/citadel-api ../target/debug/examples/hqc-wrapping-interop
```

Use a disposable Linux host with curl, setpriv, Python cryptography, Node 22 and a traversable path to the service binary. The root fixtures create synthetic credentials, make test requests as separate numeric UIDs, and write ephemeral sender secrets under temporary private directories. For the offline VM trial, set the documented initrd, kernel and BusyBox variables, select `CITADEL_KEM_VM_CASE=hqc` and set `HQC_NODE` to the Linux Node binary. Supply the installed JS client as the second vm.sh argument. The network-free guest runs the independent client against the socket service.

## What the implementation covers

The native service derives the public key from the 32-byte private seed using the HQC team's reference code. The public key is 2,241 bytes, the ciphertext 4,433 bytes and the shared secret 32 bytes. Every reference vector must reproduce the public key and decapsulated secret. The socket trial uses a separately maintained TypeScript encapsulator. The client checks exact shared-secret equality and opens an authenticated binary message. The service enforces key disable and peer identity before releasing a secret. [Upstream version](https://gitlab.com/pqc-hqc/hqc/-/tree/06567ccbad10580d78dd7863b15d23f41076d57f) and [independent client](https://github.com/dajiaji/webpqc).

The application-layer trial follows the two-KEM construction in NIST SP 800-227, sections 4.6.1 and 4.6.3, equation 15. In the experimental profile, SHA3-256 takes the two shared secrets, both ciphertexts, both full public keys and a final fixed suite label, in that order, X-Wing first. All fields have fixed lengths for this exact profile. The two provider processes use different UIDs, seeds, version IDs and authorities. Each guarded authority has a witness on a different filesystem from the primary. This test profile has no assigned production suite ID. The NIST construction provides a basis for review. Its approval conditions and the security of this particular composition require separate assessment. [NIST SP 800-227](https://doi.org/10.6028/NIST.SP.800-227).

The opt-in Rust envelope library implements the combined key derivation and authenticated data-key wrap/unwrap. Its deterministic regression fixture comes from an independent Python SHA3 and AES-GCM calculation. During migration the Rust adapter wraps each new data key; Python independently derives the key from the two provider responses and opens that same wrapper. The combined secret wraps a random data key using AES-256-GCM. The data key encrypts the record under a separate nonce. The migration fixture binds domain, destination key, record ID, AAD, context and both trusted provider versions to both AEAD operations. The outer envelope goes through Citadel's existing scoped v1 stored-record API. The test uses the existing SQLite compare-and-swap worker and verifies exact destination plaintext before replacement. The plaintext is visible to the authorized migration process. The separate experimental native API path below enforces this policy directly.

## Custody and release boundaries

- The experiments cover dual control of the migrated record's data key. The separate [live KEK conversion](../GUARDED_RECOVERY.md#live-custody-of-a-project-kek) adds both providers to selected project KEKs. Other hierarchy levels keep their configured formats. The v1/v2 server and archived source records retain their original behavior.
- A seed credential is sufficient to run its component off-service. Both seeds or both sender secrets would suffice to bypass online policy for the inner record. Filesystem permissions and logical separation within one host leave a shared administrator. The lab assumes a trusted host and authorized migration operator.
- The restore trial copies both historical seeds and authorities while retaining current witnesses. It tests disable and restart separately for each component. Independent administration, separately retained witness histories, loss of either site, and stale backups containing the pre-migration plaintext path require deployment-level tests.
- Before assigning a wire identifier, obtain independent review of the exact combiner, encodings, implicit rejection, downgrade behavior and failure paths. The native integration pins both versions in an operator-managed manifest and checks both record scopes on migration. The application-layer fixture uses distinct destination keys and assumes all writers cooperate with its revision check. A production migration must reject any apparently migrated record lacking authenticated proof of the destination profile.
- Qualify capacity, resource exhaustion limits, private-key handling and timing on intended hardware. Test all retained parent-key and backup paths before retiring the source. There is no production authorization or general Google KMS equivalence claim from these experiments.

For local provider capacity, run `sudo env PATH="$PATH" python3 hqc/provider_capacity.py SERVICE XWING_CLIENT HQC_CLIENT` with competing jobs stopped. Stdout records each measured latency and throughput. The caller opens a fresh authenticated Unix HTTP connection per component, performs the two provider calls sequentially and combines the results. A sample must recover the expected bytes. This measures the provider portion of a read. It excludes public-key retrieval, Citadel API authorization, record decryption and network transport. Report both sessions and deployment-specific targets separately.

## Native tenant API

On Linux x86-64 GNU, build the reference provider with `hqc/build.sh /tmp/hqc-build` from `citadel-kem`. Build the API from the checkout root:

```sh
CITADEL_HQC_BUILD=/tmp/hqc-build cargo build --locked -p citadel-api --features hqc-records
sudo python3 citadel-kem/hqc/native_api.py target/debug/citadel-api /tmp/hqc-build/citadel-kem
```

The HQC dependency is statically linked. Use a trusted build directory produced by the pinned script. Native encapsulation uses only the HQC public key. Both decapsulation seeds stay with their separate provider processes.

Create a **new** DataEncrypting key with `record_suite` set to `xwing-hqc1-v51-experimental`. In the operator-owned `CITADEL_KEM_BINDINGS` file, bind the new key to both providers. Keep the socket directories supervisor-controlled, and use different provider UIDs. The following shows the shape of one entry; substitute actual IDs, full fingerprints and socket paths.

```json
{"domain":"DOMAIN_ID","key_id":"NEW_DEK_ID","version":"xwing-FINGERPRINT","socket":"/run/citadel/x.sock","hqc":{"version":"hqc-1-v5.1-FINGERPRINT","socket":"/run/citadel/h.sock"}}
```

Use the existing v2 record write, read and migrate endpoints. The server selects the profile from the trusted binding. The stored outer format is `citadel-record-xwing-hqc1-v51-exp01`. It identifies both versions. The immutable suite on the key version restricts the keystore to the dual-provider purpose even when the manifest is removed or replaced with an X-Wing-only binding. Rotation copies that restriction. The DEK's outer keypair still uses the A3 hierarchy. Inside that envelope are the X-Wing ciphertext, HQC ciphertext and wrapped data key; recovering the payload requires the two providers. Read and write bind the domain, logical key, record ID, provider versions, caller AAD and context. Guarded providers can each deny a read after restoring stale primary data.

For eligible SQLite application records use `examples/migrate_records_sqlite.py DATABASE NEW_DEK_ID --dual-provider`. The worker uses the scoped native migration endpoint. The server authenticates the source and verifies the new plaintext before returning. On resume, a row already marked with the destination profile requires a successful authenticated read. A migration to an X-Wing-only binding from a dual-provider record is denied. An authorized reader can still copy plaintext elsewhere. The retirement tool can check both provider fingerprints in live records and registered cold backups. Use `examples/retire_tenant_provider.py --verify-records` with the positional arguments in [guarded recovery](../GUARDED_RECOVERY.md). Set `CITADEL_API_URL` to the trusted HTTPS origin and `CITADEL_API_KEY` to a record-read credential for the inventory's domains. The scanner rejects any row referencing the target logical key or either pinned provider version. It requires a successful authenticated read for every surviving row, including backup rows, before disabling one specified provider. Plaintext passes through the operator process. Run it only on an authorized host.

Fence writers, provider binding changes and backup creation throughout the check and disable. Register every retained cold application database with its trusted checksum, including older copies retained after a migration. The tool cannot discover omitted archives, other services using the same provider, or parent-key dependencies. Those require a separate custody inventory before retiring a shared authority. Legacy mode still stops on a dual-provider row.

Scope: this experimental API and keystore enforce the write restriction on this branch. Run all writers at an appropriately qualified revision. Historical binaries and offline access to backup material are separate trust boundaries. Project KEKs can now use per-unwrap dual custody. Root and domain custody, independent cryptographic review and production qualification remain open.

To measure complete native HTTP reads, use the release build and add `--capacity /new/path/results.jsonl` to the native API rehearsal. Run without competing tests. This uses 1 KiB plaintexts, fresh loopback HTTP connections, 16 warmups and 64 measured requests per cell. At concurrency 1 and 4 the order is X-Wing/X-Wing, X-Wing/dual and dual/X-Wing. Every response is checked against the original plaintext. Rows include elapsed times, HTTP statuses and equality results. The local fixture raises its rate limit to measure the endpoint; deployment-specific capacity targets require separate qualification.

## Candidate review and acceptance record

For a review, pin the candidate Git commit and built artifact digests. Review the fixed field order and lengths above against the encoder and decoder, independent vectors, domain and record context binding, provider identity pins, malformed-input handling, and the behavior after either authority becomes unavailable. Include the keystore purpose checks on legacy and migration routes. Review who can access each seed and the consequences of restoring either witness. Record reviewer identity, commit, findings, remediation and retest disposition.

For deployment qualification, retain the exact build settings, topology, sustained concurrency, agreed latency and throughput targets, outage duration, and independent operator's exact-message read and denial results. The readiness record also needs the separately tracked private-byte timing decision, full parent wrapping migration, and coverage of every retained application and key store. Local rehearsal results apply to the tested candidate and host. The [catalog-based retirement procedure](../GUARDED_RECOVERY.md#catalog-based-planned-retirement) covers the dependency scan.
