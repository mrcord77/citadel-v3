# Citadel validation matrix

The [December 9 release record](docs/releases/2026-12-09.md) maps the integrated upgrades to their operating guides and qualification limits.

Updated December 9, 2026.

This edition replaces the older alpha-promotion checklist with the implemented
test paths and their observed scope. The source repository and test commands
identify the behavior to reproduce. Local evidence archives record each
executable, source revision, input, output and failed setup attempt.

## Integrated December 9 upgrades

The repaired source at `2057f35` passed 478 default, 479 HQC-enabled and 511 FIPS-feature workspace tests. Each profile reported eight ignored cases. Separate runs exercised selected ignored cases, and the prepared-token workflow exercised device custody. Counts and individual exclusions appear in the [profile receipt](gauntlet/receipts/integrated-workload/2026-12-09-workspace-profiles.json).

| Milestone | Local evidence and scope |
| --- | --- |
| A3, A4, A7 | The signed Linux rehearsal interrupted offline master-key rotation, recovered on a fresh kernel and verified exact plaintext and retained denials. It checked the installed release files under the local signing identity. |
| A2 | Fresh-store Linux device custody was exercised using an emulated PKCS#11 device. Removing the device denied access. Reinstalling the enrolled device restored an authorized read. |
| C1 | Guarded and dual-custody customer imports were exercised with the provider services. The stored-invoice endpoint required both providers in the dual profile. |
| A5 | Two services sharing an authority on a third Linux VM preserved acknowledged credential revocation through restart, stale credential-file restore and network rejoin. Two fresh runs each completed 62 recorded steps and decisions. |
| A6 | The [integrated workload](docs/INTEGRATED_WORKLOAD.md) exercises authorized data, refused requests and operator actions under traffic. Its performance claims apply only to the measured profile. |

These milestones used one physical host. The file-backed workload, the emulated device rehearsal and the dual-provider rehearsal exercised different custody configurations. Physical second-host recovery, independent review and the private-byte timing finding remain open.

## December 8 baseline configurations

| Configuration | Recorded result | Interpretation |
| --- | --- | --- |
| Default Rust workspace | 461 passed, zero failures | Ordinary run initially listed nine ignores |
| Experimental HQC Rust workspace | 462 passed, zero failures | Opt-in hqc-records configuration |
| Optional FIPS Rust workspace | 494 passed, zero failures | Tested linked module identity and mode with the feature enabled |
| KAT feature suite | 190 passed | Includes direct production-provider vectors and independent comparison |
| Native ML-KEM provider | 45 library and seven ACVP/randomized checks passed | Optional provider build with pinned upstream |
| Legacy compatibility | 57 passed | Legacy V2 stream and V1 envelope feature configuration |
| Release stress | Six RustCrypto and six FIPS checks passed | Default routine roundtrip, nonce and cross-suite workloads |
| Native Windows HTTP | Two runs of 19 passed, zero failures or skips | Fresh MSVC build, including a source/data/log path containing spaces |
| FFI sanitizer and interpreter | 23 ASan/LSan and 23 Miri tests passed | Memory behavior on the exercised FFI paths |

Counts overlap between build configurations and represent their recorded
revisions. All executable ignored tests ran explicitly. These include 10,000
roundtrips, large-message roundtrips, an unprivileged permission-denial test and
a quiet public-failure timing comparison. Three ignored examples passed with
their intended features. Two keystore setup examples were repaired into
executable documentation and passed separately.

## December 9 offline rotation and recovery

The Linux file-provider coordinator passed 35 interruption and refusal cases with real key and backup files. The campaign covers process exits immediately around publication, cancellation before publication, damaged inputs or staged outputs, and competing locks. Replay with `scripts/security/test_offline_master_rekey.py` against the built CLI, root-key utility and artifact helper.

A disk-backed QEMU rehearsal cut the preparation guest after the first durable replacement, resumed the transaction in another guest, then restored two pre-revocation backups in a fresh guest with the source disk detached. It checked exact message recovery, credential and key denial and retained replay decisions. See [clean guest recovery](docs/CLEAN_VM_RECOVERY.md) and the [offline rotation procedure](citadel-keystore/OFFLINE_MASTER_ROTATION.md). These tests ran on one physical host.

The local release rehearsal exercised a detached signature, an independently supplied expected commit and public key, a complete file manifest, an SPDX bill of materials and local build provenance. A substituted binary, manifest, signer, revision or provenance file, and an extra file each caused rejection. See [candidate verification](scripts/release/README.md).

## Device-root custody rehearsal

The opt-in Linux device-root profile runs credential HMACs and upper-hierarchy wrapping on separate PKCS#11 token objects. The SoftHSM provider suite exercises object attributes, refused export, replaced keys, binding to the ID and version, and successful recovery after trusted module relocation. The VM rehearsal exercises an actual authorized decrypt across boot, loss of the token during service, refusal of a substituted token, and recovery with the original one. See the [device operator guide](docs/DEVICE_ROOT_PROVIDER.md) and `scripts/security/device_root_vm.sh`. Results apply to this emulator. Hardware qualification and device backup recovery require separate work.

## Required behavior and replay entry points

| Behavior | Assertions checked | Entry points |
| --- | --- | --- |
| Algorithm conformance | Exact ML-KEM vectors, independent comparison, AES-GCM/KDF/ECDH vectors | citadel-envelope tests, including production_mlkem_acvp and v2_vector_a4; kat feature |
| Wire and metadata binding | Wrong AAD/context, altered suite, recipient, ciphertext and record identity fail | Envelope composition/property tests and scripts/security/stored_records.py |
| Hierarchy and lifecycle | Root/Domain/KEK/DEK roles, rotation, revoked parent and state transitions | citadel-keystore tests, including vertical_slice and lifecycle properties |
| Credentials and domain access | Unrelated domains and missing scopes receive no plaintext; revoked credentials stay denied across processes and restart | scripts/security/restart_durability.py and replica_revocation.py |
| Managed-message replay | One success per concurrent claim, replay after restart remains denied | ReplayStore tests, live concurrency and Redis workload |
| Stored-record use | Repeat authorized reads return the exact submitted content | scripts/security/stored_records.py and native API record tests |
| Record migration | Source/destination content matches; edit survives; interrupted batch resumes; retirement checks dependencies | scripts/security/record_migration.py and tenant_kem_records.py --guarded |
| Project wrapping migration | Prepare leaves live key unchanged; missing grants block commit; retained versions survive restart, retry and destination rewrap | citadel-kem/hqc/staged_live_kek.py |
| Request and custody approval | Two signatures bind trusted request, deployment, witness and actual component ciphertexts; substituted contexts fail | citadel-kem/hqc/bound_request_trial.py and REQUEST_APPROVAL.md |
| Provider interoperability | Independent clients derive matching secrets and open exact messages | citadel-kem/interop/check.py, hqc/dual_custody.py and scripts/security/provider_interop.py |
| Provider link identity | Wrong certificate pin, hostname and UID fail; retired certificate/pin fail after rollover | citadel-kem/hqc/link_trial.py and rollover_trial.py |
| Revocation recovery | Caller loss and retry preserve accepted operations; stale application backups retain current denial | scripts/security/retained_requests.py and recovery_revocation.py |
| Root custody | Correct root recovers complete hierarchy; wrong root fails; domain revocation survives reopening | citadel-keystore/tests/root_custody.rs and ROOT_CUSTODY_SCOPE.md |
| Local virtual storage cut | Acknowledged disable survives guest power cut and stale provider disk restore with current witness disk | citadel-kem/interop/guarded_power.sh |
| Operator visibility | Correct provider becomes unavailable during its pause and returns ready afterward | scripts/ops/provider_health.py and the invoice VM rehearsal |
| Complete service recovery | All test services stop, both provider kernels change, signing seeds and current authorities recover; exact invoice and denial rules persist | citadel-kem/hqc/INVOICE_REHEARSAL.md and invoice_vm.py --cold-restore |
| New approvals after recovery | Withdrawing restored grants denies reads; recovered custodians sign a fresh window and reopen the exact invoice | Complete invoice service recovery |
| Deployment | Fresh image, real service start, container/pod replacement and retained replay/revocation | deploy/VALIDATION.md, production Compose and isolated systemd/Kubernetes tests |

The complete invoice workflow ran twice after integration of transport
diagnostics and signing-seed recovery. Twenty exact reads in each session
yielded local p95 of 121.5 and 185.9 ms. Four backup-through-provider-link-ready
observations ranged from 20.91 to 30.52 seconds. Other builds shared this host,
so these numbers describe the observed local workload.

## Supporting assurance

| Check | Fresh result and boundary |
| --- | --- |
| Kani | Two parser proofs passed for bounded inputs up to 256 bytes |
| Loom | Two concurrency models passed |
| ProVerif | Plaintext secrecy and ordinary correspondence proved in the symbolic model; replay injectivity remained unproved |
| CryptoVerif | Four A3/A4 CTD2 model files produced their expected secrecy results with CryptoVerif 2.12 |
| Source checks | Rust formatting/default-HQC clippy and Go formatting/vet/race tests passed |
| Dependency checks | Cargo audit/deny and Go scans completed under the recorded policy; visible warnings remain in the supply-chain record |
| Public-failure timing regression | Quiet bad-AAD versus tampered-ciphertext check passed its rule with a 3.3% mean difference |
| Private-byte timing finding | Open; the public-failure comparison does not test the rejection-secret observation |

The models encode their own assumptions and bounds. They do not prove the
entire compiled service. See [timing scope](TIMING.md), [supply-chain scope](SUPPLY_CHAIN.md)
and [security maturity](SECURITY_MATURITY.md).

## Repairs found during qualification

Testing corrected a parallel hierarchy-test fixture, an obsolete A4 corpus
expectation, OpenAPI nullable declarations, the fresh-store systemd gate,
Kubernetes monitoring declarations and Windows cargo-process waiting. The
original failed attempts remain in the evidence. The A4 generator now shares
the independently checked current transcript vector. The TLS control's
alternate certificate is issued before the guest clock-validity check.

## Deployment limits

All local VMs, containers and native processes ran on one physical computer.
The WSL application/orchestrator kernel stayed alive while the API, links and
provider services were stopped. Signing identities and backup media had one
operator. Current witnesses and revocation/checkpoint state remain explicit
recovery dependencies.

Separate-site operation, independent human recovery, physical-drive power loss,
the intended production workload, long-duration history and independent
security review require their corresponding evidence. The default Docker
image and experimental HQC deployment have separate feature configurations.
The file keystore and audit chain require one writer per data volume, even
when replay claims use Redis.

Historical receipts remain under [gauntlet/receipts](gauntlet/receipts).
Earlier counts identify their own revision and environment. Use the current
[upgrade register](citadel-kem/UPGRADE_STATUS.md) for the implemented status and
[release edition record](docs/releases/2026-12-08.md) for the documentation transition.
