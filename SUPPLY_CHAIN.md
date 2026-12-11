# Supply-chain review

Updated December 10, 2026.

The Rust workspace, Linux Go service and independent Rust client have separate
dependency graphs. A test-only dependency in a workspace lockfile can remain
absent from the shipped binary. Preserve both lockfiles and the resolved feature
tree when identifying a deployed build.

## Current providers

| Component | Selected dependency | Build scope |
| --- | --- | --- |
| Default ML-KEM | RustCrypto ml-kem =0.3.3 with zeroization | A3/A4 envelope and selected API operations |
| Default classical KEM | x25519-dalek 3.x and p384 0.14 | A3 and A4 respectively |
| Default AEAD | aes-gcm 0.11 with cipher-stack zeroization | Rust envelope |
| Classical message signing | ed25519-dalek =3.0.0 with zeroization and PKCS#8 | Native pure Ed25519 software signing |
| Classical digest signing | p256, p384 and k256 0.14.0, ecdsa 0.17.1, elliptic-curve 0.14.3 | Native software signing of SHA-256 or SHA-384 digests |
| Native RSA signing | aws-lc-rs =1.17.1 with aws-lc-sys | RSA-3072 PSS and PKCS1-v1.5 software signing with SHA-256 |
| Post-quantum signing | ml-dsa =0.1.0-rc.9 with zeroization | Signatures, assertions and custody approval |
| Linux X-Wing/ML-KEM provider | CIRCL 1.6.5, Tink Go 2.9.0 KWP, Go 1.26.12 | Separate UID-authorized service |
| Experimental HQC | Pinned HQC v5.1 source and C bridge | Explicit HQC-enabled Linux build |
| Optional native ML-KEM | Pinned mlkem-native submodule | Explicit native feature |
| Optional FIPS backend | aws-lc-rs with aws-lc-fips-sys =0.13.11 | Explicit fips feature |

The root [Cargo.lock](Cargo.lock), service [go.mod](citadel-kem/go.mod),
independent-client [Cargo.lock](citadel-kem/interop/Cargo.lock) and
[HQC build script](citadel-kem/hqc/build.sh) control the exact dependency inputs.

RustCrypto's published security warning for the selected 0.3.3 release states that the ML-KEM implementation has never undergone independent audit. Citadel's local test evidence covers known-answer vectors, interoperability and recovery. An assessment of this provider and its use in Citadel remains an external assurance requirement. [Version-pinned upstream documentation](https://docs.rs/ml-kem/0.3.3/ml_kem/#%EF%B8%8F-security-warning).

The December 10 review also checked whether a newer AWS-LC certificate supports changing the optional FIPS pin. NIST security policy 5596 identifies the static cryptographic boundary as AWS-LC FIPS 4.0.0. The five published, non-withdrawn `aws-lc-fips-sys` 0.14.x tags at this review referenced AWS-LC source headers labeled 4.1.0 or 4.2.0. Selecting a 4.x crate by major version alone would leave the exact certified object and operating environment unverified. The optional 3.1.0 build therefore retains the documented exceptions pending artifact and deployment qualification. [NIST security policy, pages 5–7](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf), [AWS package releases](https://github.com/aws/aws-lc-rs/releases).

The 0.3.4 RustCrypto candidate passed functional vectors and randomized
roundtrips. The recorded eight-reader throughput bound missed the release
acceptance criterion. The selected 0.3.3 pin remains. See [provider decisions](PROVIDER_DECISION_LOG.md)
and [timing/performance criteria](TIMING.md).

## Fresh audit results

On December 10, the unfiltered workspace audit reported RUSTSEC-2026-0042 and RUSTSEC-2026-0043 against the optional AWS-LC FIPS dependency. The configured cargo-deny policy passed on signing candidate `1786805`. It had rejected the earlier build because the registry withdrew ecdsa 0.17.0. Updating to 0.17.1 also updated elliptic-curve from 0.14.1 to 0.14.3, which is shared with P-384 envelope operations. The ML-KEM dependency remains pinned at 0.3.3.

The local December 8 campaign ran cargo audit, cargo deny, the independent
client audit and the Go vulnerability scan. Cargo deny passed its advisory,
bans, license and source policy. Cargo audit retained five allowed warnings.
Go reported zero identified reachable vulnerabilities and four findings in
required modules outside the scanned call paths.

| Warning | Resolved crate | Recorded scope |
| --- | --- | --- |
| RUSTSEC-2021-0139 | ansi_term | Unmaintained timing-bench tooling dependency |
| RUSTSEC-2024-0375 | atty | Unmaintained timing-bench tooling dependency |
| RUSTSEC-2021-0145 | atty | Potential unaligned read in development tooling |
| RUSTSEC-2026-0173 | proc-macro-error2 | Unmaintained build-time dependency in the independent comparison graph |
| RUSTSEC-2026-0486 | rustix | xattr buffer initialization warning surfaced in the resolved dependency graph |

The current [deny.toml](deny.toml) and [CI policy](.github/workflows/ci.yml)
define which findings fail. Re-run the scans on the proposed lockfile and
inspect the actual shipped feature graph when a warning's applicability changes.

## Optional FIPS module policy

The exact aws-lc-fips-sys pin identifies AWS-LC FIPS 3.1.0. The optional build
tests linked-module version, active mode and entropy state. The runtime health
field describes module identity and operating mode; the deployment's validation
status requires its own operating-environment and policy assessment. Citadel
has no product certification.

Pure-Rust seed expansion and ML-DSA signing are separate from the backend's
envelope-operation boundary. The [threat model](THREAT_MODEL.md#fips-validation)
describes that scope. Module certificates apply under their stated conditions;
a successful local test on WSL or a Debian container supplies local build evidence.

The repository policy retains two ID-scoped exceptions in the pinned FIPS
dependency. RUSTSEC-2026-0042 concerns CRL processing and RUSTSEC-2026-0043 concerns
AES-CCM tag verification. Citadel's envelope uses AES-GCM and performs no
X.509/CRL processing inside that module. Reassess these exceptions if the
application begins using those operations, the module changes or a suitable
replacement is selected. The separate Go TLS link has its own dependency graph.

## Build and licensing

The Dockerfile pins Rust 1.96.1. Individual crate manifests and current
transitive dependencies determine minimum build requirements. Optional FIPS
builds need CMake, a supported C/C++ compiler, Go and Perl. The local full FIPS
workspace passed. A release stress build required a clean target using Clang
after the installed GCC version triggered upstream compiler diagnostics.

The HQC provider uses its own source/CMake prerequisites and Go bridge. The
native ML-KEM feature needs its pinned submodule and native compiler. These
optional builds should be reproduced independently of a default pure-Rust build.

**License note (`fips` feature only):** the `OpenSSL` license term carries the historic
advertising clause, which is commonly treated as incompatible with GPL/AGPL
redistribution of combined works absent an explicit exception. Citadel is
AGPL-3.0-or-later. [`LICENSE-EXCEPTION`](LICENSE-EXCEPTION) grants an additional
permission under AGPL section 7 covering exactly this combination, granted by the
copyright holder (RepoSignal LLC / Andre Cordero) on his own code. The `fips`
feature is opt-in and off by default; the default pure-Rust build links no
OpenSSL-licensed code.


## Historical decisions and reproducibility

PR 27 updated serde_json to 1.0.157 after parsing advisories. Older provider
bakeoff receipts and removed-provider comparisons retain their original pins.
A historical pass describes that revision. Fresh tests and a reviewed
dependency tree are required after a relevant lockfile or feature change.

Record source and submodule commits, enabled features, compiler/tool versions,
binary hashes and raw test results. Run the default and selected deployment
configurations, known-answer tests, retained-data compatibility and recovery
checks before changing provider versions.

## Signed Linux candidates

The [release candidate procedure](scripts/release/README.md) builds the default
Rust API, CLI, offline master-key rekey helper and Linux Go software provider
from a clean committed checkout. It packages the source archive, exact build
commands, tool versions, lockfile hashes and resolved dependency inventories.
The SPDX 2.3 inventory includes the full resolved Cargo graph, including optional
and development dependencies. The default Cargo normal/build graph and Go
binary module information provide additional build-scope records.

An operator's detached signature binds the complete SHA-256 file manifest,
including the SBOM and provenance. Verification requires a trusted public key and
an expected full source commit supplied independently of the candidate. The
rehearsal executes packaged tools and checks rejection of altered binaries,
provenance and manifests, added files, a wrong signer and a wrong source revision.

Local rehearsal signatures use a disposable test key. The provenance describes
an operator-controlled local build. Hosted builder attestation, reproducible
binary comparison and operational release-key custody require separate evidence.

## Device-root runtime dependencies

The optional Linux device-root profile invokes the packaged helper with isolated system Python and uses the installed PyKCS11 binding. It checks the configured PKCS#11 module against the operator-pinned SHA-256 digest. Track the system Python, binding, token module and firmware separately from the Rust and Go package inventory. The SoftHSM2 rehearsal records the emulator module identity. See the [device-root operator guide](docs/DEVICE_ROOT_PROVIDER.md).

### Native software RSA-OAEP dependency

The native RSA3072/OAEP-SHA256 profile pins `aws-lc-rs =1.17.1` with `aws-lc-sys` and `alloc`, using the already locked AWS-LC provider via its public generation, SPKI/PKCS8 encoding and OAEP APIs. This makes the native library dependency part of the default keystore build. It does not confer FIPS certification. Build-feature changes require separate qualification. See [RSA-OAEP](docs/RSA_OAEP.md) for the bounded purpose and exclusions.

An initial `rsa0.10.0` candidate failed the pinned published Wycheproof conformance gate and was excluded from the final dependency graph. Citadel does not repair provider padding through local custom code. Public disposable vector provenance is retained with the committed fixture. The historical provider audit and ML-KEM timing evidence are separate assurance questions.

### Go software builds and reference clients

The KEM provider and Tink Go reference client require Go 1.26.12 or later. The December 10 Go vulnerability database reported GO-2026-7052 in the 1.26.11 build inventory. A whole-module source scan traced the flagged standard-library function to the interoperability tool, and a binary scan also found the symbol in the earlier signed provider. These scans establish which symbols were reported. Exposure to the reverse-proxy scenario requires additional deployment evidence. The upstream patch is available in [Go releases](https://go.dev/dl/).

The Java stored-record example builds separately with JDK 21 and two checksum-pinned dependencies. Operators distributing its classes should also retain their JDK and jar identities. [Java dependency hashes](examples/java/DEPENDENCIES.sha256)

The local release builder reads the selected Go compiler from the provider module directory and compares it with the version embedded in the packaged executable before signing. The signed provenance records that compiler under `provider_compiler`. The full build metadata remains in `go-binary-modules.txt`. Earlier manifests can be checked against their retained build metadata.


The explicit RSA3072/AES256-KWP customer-seed import method adds only Tink Go 2.9.0's `kwp/subtle` primitive to the Linux provider, using the existing Go RSA and AES implementations. No Tink keyset parser or envelope AEAD is used by that import path. The service go.mod/go.sum pin this addition without changing existing module versions; the resolved binary inventory distinguishes linked modules from test-only module checksums. Tink describes maintained code review/testing practices, but this does not establish an independent audit of this integration or module validation. See the [bounded import contract](citadel-kem/CUSTOMER_KEY_IMPORT.md) and [pinned Tink primitive documentation](https://pkg.go.dev/github.com/tink-crypto/tink-go/v2@v2.9.0/kwp/subtle).

The December 10 bounded RSA+KWP candidate was rescanned with Go 1.26.12 and govulncheck v1.10.0 in both source and frozen-binary modes. Both completed with exit 0 and no symbol-level findings. Six module/package advisory records covering five advisory IDs were retained in each raw scan; they were not removed from the evidence or described as absent. This is a reachability assessment of this build, not proof that all dependencies are vulnerability-free or independently audited.
