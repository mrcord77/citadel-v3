# Stage One scope decisions

This document records the recommended decisions for the two open scope rows. It is a product decision record, not evidence of a physical deployment or an independent review.

## G35: location and residency

Stage One implements logical location admission for the configured named-handle profile. The existing resource path includes its location. The independently retained checkpoint binds the configured admission policy. Direct native administration and offline maintenance require separate controls. Backups, audit logs, replicas, maintenance workers, and external providers belong in the residency inventory.

`scripts/security/location_manifest.py MANIFEST POLICY LOCATION` validates the declared inventory against the existing execution policy before launch or restore. All six resource categories must be present and every declared location must be permitted. The command returns exit status 1 on refusal. It reports the hashes of both checked inputs. This is an operator preflight, and deployment automation must require its successful result. Physical placement requires independently verified infrastructure evidence.

Add `--launch COMMAND` to validate the inventory and execute the service with the checked key-handle policy path. The service retains its existing runtime policy checks. The launch boundary validates the operator's inventory before process creation. Changes to the residency manifest after launch require service restart and revalidation.

The fresh `location_live_manifest.py` run used the signed d09b748 API and CLI. It recovered the exact invoice, refused invalid policy inputs and an unauthorized direct route, recovered after restart, and refused process launch in a disallowed region. Its receipt is retained in `Citadel_Stage1_ICM/runs/location-manifest-live-20261215-retry/receipt.json`. This run used WSL processes on one host. The first attempt retained its failure when a FIFO fixture was created on the Windows filesystem. The successful retry used an ephemeral Linux fixture directory for POSIX FIFO support and kept receipts on C.

Stage One does not promise physical residency of those supporting resources. That promise requires deployment evidence covering the storage, backup, logging, and failover paths. The later physical-residency profile should use region-bound cells, an immutable location-to-cell map, and a restore test that rejects a manifest from another region.

Acceptance tests for the logical profile run on separate VMs and cover creation, encryption, decryption, policy replacement, policy disappearance, checkpoint mismatch, restart, stale restore, and failover. A successful VM run qualifies the logical admission behavior only.

The integrated debug build also recovered the original message under the same key and completed a new operation after fallback. The test validated the fallback inventory before calling the native restore rehearsal directly. Both processes shared one Linux boot.

The existing two-boot VM receipt measured 664 workspace checks, 313 changed-permission requests, 178 denied-state checks, 16 policy assertions, 6 post-restore retries, and 2 VM boots. It reports the named-handle logical location profile as passed while explicitly excluding physical geography, native administration, replication, backups, and logs.

## G41: policy withdrawal during an operation

The branch adds a [final authorization and policy check](DECRYPT_POLICY_PUBLICATION.md) to native envelope and stored-record decrypt. The response test reads an actual file, verifies the exact allowed plaintext and checks that changed revision, missing policy and withdrawn access suppress it. It exercises the response function directly. A subsequent two-process HTTP rehearsal passed simultaneous withdrawal, denied retry and restored access with a shared file. Independent-site propagation remains untested.

## G53 and G60

The [client module](PKCS11_COMPATIBILITY_PLAN.md) and [recovery rehearsal](REGIONAL_SERVICE.md) establish limited local capabilities. Neither qualifies the entire corresponding service offering.

## Evidence boundaries

VM tests cannot establish physical HSM non-exportability, dedicated hardware tenancy, trusted attestation roots, independent-site recovery, processor-wide side-channel safety, or certification. Those rows remain external-evidence requirements.

## Detached inventory rehearsal

With CITADEL_VM_LOCATION=1 the clean restore harness carries a six-category test inventory from the source guest to a separate restore guest. The restore guest validates the fallback and requires each of six out-of-region substitutions to fail before it starts restore. On December 15 both boots passed, including original plaintext, key identity, new operations and inherited denials. The source disk was absent from the second guest. The native administrative route remained available in the out-of-region control. Operators must separately constrain that route. The fixture is a declared inventory, without physical placement attestation.
