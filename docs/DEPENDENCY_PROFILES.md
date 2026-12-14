# Explicit Cargo dependency profiles

The repository's root Cargo manifests and lock remain the historical resolution.
`software-patched` is a separate, opt-in source export with a checked-in lock;
it is not selected by a Cargo feature or by changing the root lock in place.
Both paths retain ML-KEM 0.3.3. Neither path establishes certification.

| Export | AWS-LC Rust | Default sys | Optional FIPS sys | Meaning |
| --- | --- | --- | --- | --- |
| software-patched | 1.17.4 | 0.45.0 (AWS-LC 5.7.0) | 0.13.17, resolution only | Software API/CLI; `fips` compilation explicitly refused |
| historical-fips | 1.17.1 | 0.42.0 | 0.13.11 (module 3.1.0) | Original source and lock, built with original `fips` feature |

The patched wrapper requires FIPS sys >=0.13.17; retaining the exact historical
0.13.11 pin in the same resolution fails Cargo resolution. Separate exports
preserve that original profile without representing a changed module as the
historical module. The patched optional FIPS crate appears in Cargo.lock but is
not linked by the default software build. The source fence prevents enabling
that profile through `--features fips`. Historical software/default dependencies
remain affected versions; preserving a historical profile is not recommending
it for a new deployment.

AWS bulletin [2026-196](https://aws.amazon.com/security/security-bulletins/2026-196-aws/)
lists 1.17.4 and sys 0.45.0 among fixed versions. Its finding concerns the
multi-update padded CBC/ECB streaming path. Citadel's direct calls use RSA OAEP,
RSA signing, and (in the optional envelope backend) GCM, HKDF and ECDH; this
static inventory does not establish every transitive path or remove the value
of a dependency update. No trigger case was constructed or run.

NIST [certificate 5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596)
and its [security policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5596.pdf)
identify AWS-LC FIPS **4.0.0**, not 4.2.0. This repository's historical module is
3.1.0. An active certificate or a FIPS mode switch does not certify either
Citadel, this software export, or a different module version/deployment.

## Prepare, verify, build

Requires Python 3.11+, Git, Rust/Cargo and dependencies/build tools. The examples
use new output directories outside the source checkout. Replace `REVISION` with
the reviewed full commit and retain the emitted receipt SHA-256 independently:

```sh
python3 scripts/dependency_profiles.py prepare --profile software-patched \
  --repo . --revision REVISION --output /work/prepared-software
python3 scripts/dependency_profiles.py verify --source /work/prepared-software \
  --receipt-sha256 RECEIPT_SHA256
python3 scripts/dependency_profiles.py build --source /work/prepared-software \
  --receipt-sha256 RECEIPT_SHA256 --target /work/cargo-cache \
  --output /work/build-evidence --offline
```

To export the unmodified historical path, choose `--profile historical-fips` and
a different output directory. `build` automatically adds `--features fips` only
for that path. It does not assert that the resulting deployment meets a module's
validated conditions. For Windows Git worktrees accessed through WSL, supply
`--git-dir /mnt/c/path/to/main/.git` instead of relying on a Windows `.git` link.

The tool reads source from the specified committed revision, never uncommitted
files. It refuses changed source pins, existing output directories, symlinks,
unreviewed profile locks and modified prepared content. The software export
changes exactly four source paths recorded in its receipt. Files, source archive,
profile definition and exporter each receive hashes. `build` verifies the
independently retained receipt digest, uses `--locked`, retains the Cargo log,
and copies API/CLI with artifact hashes. `--offline` requires an existing crate
cache; dependencies are not vendored by this command. Source resolution is
reproducible; identical binary bytes across hosts/toolchains are not promised.
There are no signatures or external attestations in these local receipts.

A git archive omits the native provider's upstream submodule content. This
profile qualifies the default RustCrypto provider only; it does not provision
or qualify `mlkem-native`, experimental HQC, external custodians, cross-compiles,
or arbitrary feature combinations. Release provenance must retain both the
source revision **and profile receipt/digest**: the software export is a derived
source tree, not the unmodified source commit. Existing packaging that asserts
unmodified Git source requires explicit integration of this distinction.

## Qualification

Local receipts are recorded separately from the source export. They distinguish
fresh functionality from preserved historical source/graph checks. The host API
qualification uses OpenSSL as an independent sender and tests exact plaintext,
rotation, restart, backup/restore and denied credentials/keys. The unchanged
published RSA conformance suite and authorization/lifecycle tests exercise the
patched build. This is local software assurance, not outside validation,
physical-machine failover, timing sign-off or certification. Consult the task
receipt for exact build hashes, test counts and unexecuted profiles.
### Local software result: December 10, 2026

The prepared source was 6a37c29f2c6e9492b226d128b7ccb5fa97013fa9 plus the
four listed software profile changes. A fresh locked/offline API+CLI build
passed. Two independently exported source receipts were byte-identical.
Modified receipt, lock, ordinary source, actual ML-KEM version pin and an
unregistered file were refused. The explicit build interface refused extra
feature arguments. This did not execute a complete FIPS-feature build to
qualify the source compile fence.

All 12 selected RSA tests passed, including the unchanged published OAEP corpus,
known signing vectors, authorization, audit refusal, expiry, retirement and
stale restore. All 83 independent OpenSSL sender/API checks passed, including
rotation, restart, restore and withdrawn key/credential denial. The default
stored-record example recovered the exact invoice, denied the revoked reader,
and still returned the same invoice to the other reader. This was WSL/Linux on
one host; it was not a new VM or physical failover campaign or full workspace
feature-matrix test.

The historical export's manifests and lock were byte-identical to the source
revision, and its locked FIPS feature graph retained 1.17.1/0.13.11. No fresh
historical FIPS executable or certification was produced in this task. Root
manifests and lock, root default behavior, and the ML-KEM decision were left
unchanged. Choosing a new default or adopting a different validated module is a
separate disposition; this change supplies a working software build path now.

Prepared software receipt SHA-256:
`19c1a56968431fed48c8df1fa605de196d7d25ac3f716a721f75562e7cdcb9c9`.
Historical receipt:
`89fb8a2a23e42a3f27d423f28c2cf5550ab232734ea1a3b47965000dc3413aa3`.
API binary:
`85584c50c1c322c076d2ad078eb47db11ad82a46c2af540fa382b88ea7a7a2c0`.
CLI binary:
`4a5778995456e83ab6a0af82759d54035397069997f34878c79328d8006ca238`.
## Signed software candidate

Pass `--dependency-profile software-patched` to `scripts/release/candidate.py build` to compile the optimized Rust tools from the prepared source. The signed manifest includes the preparation receipt, and the SBOM and linked-feature inventory come from that same source. The source archive contains the original revision and its preparation tool. Verify with an independently held public key, the expected source commit, and `--expected-dependency-profile software-patched`. The `source-lock` selection uses the repository's ordinary Cargo lock. Older candidates without an explicit profile identify as `source-lock`.

## Historical FIPS feature runtime check

The hosted Ubuntu build at revision 7f9dd72 used the historical lock and reported AWS-LC FIPS 3.1.0 at runtime. All four runtime assertions passed. An authorized reader recovered the exact invoice, the revoked reader received HTTP 401, and a second authorized reader still recovered the same invoice. The workflow records both binary hashes. Its scope is software behavior on that runner. Product certification and deployment qualification require separate evidence. [Hosted run and receipt](https://github.com/mrcord77/citadel-v3/actions/runs/49309322625)
