# Experimental HQC custody and cross-family migration

The optional x86-64 Linux build serves one HQC-1 v5.1 key version using the existing authorized Unix socket and guarded recovery operations. Build with Bash, Go, CMake and a C compiler. Supply a new, operator-controlled build directory. The source build pins the upstream Git object and the KAT file digest. Existing commands accept the version-specific algorithm name `hqc-1-v5.1`. The standard Go build continues to expose the original three algorithms.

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

The opt-in Rust envelope library implements the combined key derivation and authenticated data-key wrap/unwrap. Its deterministic regression fixture comes from an independent Python SHA3 and AES-GCM calculation. During migration the Rust adapter wraps each new data key; Python independently derives the key from the two provider responses and opens that same wrapper. The combined secret wraps a random data key using AES-256-GCM. The data key encrypts the record under a separate nonce. The migration fixture binds domain, destination key, record ID, AAD, context and both trusted provider versions to both AEAD operations. The outer envelope goes through Citadel's existing scoped v1 stored-record API. The test uses the existing SQLite compare-and-swap worker and verifies exact destination plaintext before replacement. The plaintext is visible to the authorized migration process. Production tenant clients cannot currently request this profile through Citadel's native record API.

## Custody and release boundaries

- The experiments cover dual control of the migrated record's data key. Existing Citadel root, domain, KEK and DEK versions retain their previous wrapping formats. The v1/v2 server and archived source records retain their original behavior.
- A seed credential is sufficient to run its component off-service. Both seeds or both sender secrets would suffice to bypass online policy for the inner record. Filesystem permissions and logical separation within one host leave a shared administrator. The lab assumes a trusted host and authorized migration operator.
- The restore trial copies both historical seeds and authorities while retaining current witnesses. It tests disable and restart separately for each component. Independent administration, separately retained witness histories, loss of either site, and stale backups containing the pre-migration plaintext path require deployment-level tests.
- Before assigning a wire identifier, obtain independent review of the exact combiner, encodings, implicit rejection, downgrade behavior and failure paths. Native integration must pin both versions in an operator-managed manifest, enforce both record scopes on migration, and audit each decision without key material. The application-layer fixture uses distinct destination keys and assumes all writers cooperate with its revision check. A production migration must reject any apparently migrated record lacking authenticated proof of the destination profile.
- Qualify capacity, resource exhaustion limits, private-key handling and timing on intended hardware. Test all retained parent-key and backup paths before retiring the source. There is no production authorization or general Google KMS equivalence claim from these experiments.

For local provider capacity, run `sudo env PATH="$PATH" python3 hqc/provider_capacity.py SERVICE XWING_CLIENT HQC_CLIENT` with competing jobs stopped. Stdout records each measured latency and throughput. The caller opens a fresh authenticated Unix HTTP connection per component, performs the two provider calls sequentially and combines the results. A sample must recover the expected bytes. This measures the provider portion of a read. It excludes public-key retrieval, Citadel API authorization, record decryption and network transport. Report both sessions and deployment-specific targets separately.
