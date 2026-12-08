# Security policy

Updated December 8, 2026.

Citadel is unaudited software. It implements post-quantum envelope encryption, key hierarchy and lifecycle operations, API authorization, managed-message replay claims, stored records, backup recovery and an opt-in Linux provider deployment. The [upgrade register](citadel-kem/UPGRADE_STATUS.md), [security maturity assessment](SECURITY_MATURITY.md) and [validation matrix](VALIDATION_MATRIX.md) record implemented behavior and its evidence.

## Reporting a vulnerability

Use the repository's Security tab and choose Report a vulnerability. You can also email andre.cordero36@gmail.com. Include the affected commit/build configuration, expected and actual behavior, a minimal reproduction, and your assessment of impact. Share disclosure material privately.

Key management, authorization, lifecycle enforcement, secret exposure, parsing, memory safety, wire binding, replay and recovery failures are in scope. Dependency findings that affect Citadel's resolved build are also relevant. Identify any required host privilege, co-residency or physical access so the report can be assessed against the deployment boundary.

Security fixes target the current maintained source. The workspace contains separately versioned crates; record the commit and feature configuration when reporting. The support channels are listed in [SUPPORT.md](SUPPORT.md).

## Implemented cryptographic paths

| Path | Configuration |
| --- | --- |
| A3 envelope | X25519 with ML-KEM-768, followed by HKDF-SHA256 and AES-256-GCM |
| A4 envelope | P-384 with ML-KEM-1024, followed by the same envelope KDF and AEAD |
| Linux versioned provider | CIRCL X-Wing or ML-KEM through a UID-authorized Unix listener |
| Experimental dual-provider records and project wrapping | X-Wing and HQC are both required; API feature hqc-records and an HQC-enabled provider build |
| ML-DSA signing | Exact-pinned RustCrypto ml-dsa with zeroization enabled |

The default ML-KEM crate is pinned to 0.3.3. A candidate 0.3.4 build passed functional checks, but the recorded performance decision retains 0.3.3. A3/A4 wire suites and the opt-in provider record formats have different encodings and custody dependencies. See [wire specification](WIRE_SPEC_V2.md) and [tenant records](citadel-kem/TENANT_RECORDS.md).

The [workspace lockfile](Cargo.lock), [Go module](citadel-kem/go.mod), [independent-client lockfile](citadel-kem/interop/Cargo.lock) and [supply-chain policy](SUPPLY_CHAIN.md) identify resolved dependencies. The default Rust envelope uses ml-kem 0.3.3, x25519-dalek 3.x, p384 0.14, aes-gcm 0.11, HKDF/HMAC 0.12 and SHA-2/SHA-3 0.10. Build toolchain requirements follow the manifests and resolved dependencies. The Dockerfile pins Rust 1.96.1. Optional native, HQC and FIPS configurations require their additional compiler and provider prerequisites.

## Security properties and limits

- Envelope authentication binds the suite, recipient material and caller context/AAD according to its format. Opening an envelope authenticates its contents under the derived key. Sender identity requires an authenticated channel or separately verified signature.
- The API checks credentials, scopes, domain and key lifecycle before returning authorized data. Managed messages use replay claims. Stored records permit repeated authorized reads.
- Parent wrapping, operator-selected provider bindings and current retained authorities determine whether recovery is possible. A restored stale application snapshot must retain the current external revocation and witness state.
- Decryption failures use opaque errors within each documented API path. Public authentication, overload, availability and input-validation responses retain their HTTP status behavior.
- Local audit chains require independently retained checkpoints for evidence against complete replacement. The file keystore and audit chain require a single writer.
- Secret equality uses constant-time primitives. The historical private-byte timing finding remains open. Follow-up clean secret-only measurements held the rejection secret fixed and therefore did not test that observation.

The [threat model](THREAT_MODEL.md), [guarantee boundaries](SECURITY_GUARANTEES.md) and [timing record](TIMING.md) control the detailed claims. Kernel/host compromise can expose the material and permissions held by that process. Software file custody offers no hardware-isolation guarantee.

## Assurance evidence

Fresh local default, HQC-enabled and FIPS-feature workspace runs passed with zero failures after the documented test-support repairs. Separate known-answer tests, independent-provider comparisons, application recovery, model checks and memory-safety runs supplement them. Counts overlap between configurations. The [validation matrix](VALIDATION_MATRIX.md) names the checks and their limits.

The 60 bundled final FIPS 203 vectors execute through the selected RustCrypto ML-KEM provider under the test-only kat feature. Libcrux supplies an independent byte-for-byte comparison. Normal production operations use fresh randomness.

ML-DSA exact-version official-vector coverage and maintained-provider assurance remain separate from successful sign/verify round trips and enabled zeroization. Optional FIPS-mode and linked-module identity tests cover their recorded build. Citadel itself has no product certification.

No independent security audit has been completed. Internal tools, third-party libraries and external test programs establish their recorded observations.

## Upgrade and response process

Pin the deployed commit, features, binaries and provider versions. Preserve recoverable backups and current external authorities before changing them. Rerun affected conformance, compatibility, migration and recovery gates before deployment. Review wire compatibility and all retained data dependencies before retiring a version.

For a reported vulnerability, the maintainers assess impact, prepare and verify a fix, coordinate disclosure and update the applicable security documentation. Operational availability and response times follow the support arrangement in effect.

## Contact

Security reports go to andre.cordero36@gmail.com. General questions can use GitHub Discussions. Commercial support is available at andre.cordero36@outlook.com.
