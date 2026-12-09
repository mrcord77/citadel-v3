# Citadel upgrade register

This register tracks five upgrade areas for the opt-in Linux provider deployment. Local custody and VM exercises use disposable records, credentials and witnesses.

| Item | Acceptance evidence |
| --- | --- |
| 1. Live project-key migration | [Staged live KEK migration](STAGED_LIVE_KEK.md). Prepare without changing the live key, approve both destinations, verify every retained version, interrupt and resume, then read an existing record byte for byte. A stale proposal, missing lease or revoked credential must fail. |
| 2. Request-bound release | [Request-bound release](REQUEST_APPROVAL.md). Both custodians approve the same independently trusted business request. Altering tenant, object, revision, operation, deployment or ciphertext must prevent publication. Retain the request and its verified receipts. |
| 3. Root and domain custody | Identify every wrapping dependency, recover with the intended root, check exact plaintext, deny recovery with the wrong root, and preserve revocation after reopening. See [custody scope](../citadel-keystore/ROOT_CUSTODY_SCOPE.md). |
| 4. Deployment qualification | Rehearse certificate rollover, outages, restore and denial on local hosts and guests. A separately administered deployment must repeat these checks with independent custody, retained audit records and agreed workload targets. |
| 5. ML-KEM provider selection | Run functional known-answer comparisons for the pinned and candidate releases. Require the same-binary control and candidate HTTP performance bounds on representative hardware. Keep the private-byte finding under the separate [timing decision](../TIMING.md). |

## Current local completion

The [customer import workflow](CUSTOMER_KEY_IMPORT.md) supports a retained witness and ciphertext-specific release approvals. An X-Wing and HQC pair uses two component imports and two witnesses. The [paired import test](hqc/customer_pair_trial.py) encrypts its payload before import and exercises both providers and lease withdrawal. Device-backed root wrapping is a separate [opt-in profile](../docs/DEVICE_ROOT_PROVIDER.md).

The implemented local workflow covers project-key migration, independently bound release requests, file-root/domain recovery and the deployed provider operations. The ML-KEM release provider stays pinned to 0.3.3 because the candidate's recorded performance gate remains inconclusive. The private-byte timing question remains open.

Two fresh integrated invoice sessions also recovered complete services on new provider kernels, preserved credential and provider denials, restored the custodian seeds and issued fresh release approvals. Individual provider health diagnostics identified each outage. Separate Docker, systemd and Kubernetes restarts retained exact records and replay/revocation decisions. All local environments shared one physical machine.

For the current evidence map see [VALIDATION_MATRIX](../VALIDATION_MATRIX.md). For acceptance and replay see [invoice service recovery](hqc/INVOICE_REHEARSAL.md). The API needs its hqc-records feature and the service needs its HQC-enabled build; the default image's RustCrypto record paths remain separately tested.

## Replaying the link rollover

On a disposable Linux test machine use the HQC-enabled Go service built by the repository CI.

```sh
sudo python3 citadel-kem/hqc/rollover_trial.py /path/to/citadel-kem /path/to/interop-client /path/to/client.mjs
```

The rehearsal issues a new client and server certificate for each provider, stops the old link, and starts the new listener with replacement pins. It checks denial during the outage, rejection of the retired client, rejection of the retired server pin, and exact equality of the provider public key before and after rotation. The independent sender also checks that the same encrypted message opens to its original bytes across the cutover. It uses one host, a test CA, two loopback ports per provider in succession, and the same underlying guarded provider process. Separate VM and stored-record tests cover other operating conditions.

## Local results on December 8, 2026

* **Live key conversion.** A two-version project key passed staged conversion with two local custodians. The existing records on both versions decrypted exactly after restart. A subsequent write also read back exactly. Moving the already protected project key to a new provider pair preserved both records after the original pair was disabled. Stale source metadata, a changed candidate, one approved provider, concurrent service access and a revoked reader each prevented the relevant operation.
* **Business approval.** Two distinct signatures bound a trusted request to both component leases. Changing the reviewed context or receipt blocked publication. The authorized HTTP read returned the original plaintext only when both leases were present. A custodian can independently hash the actual component ciphertexts in the prepared record before signing. Inspection under an already protected project key used its existing leases and refused a missing lease. A separate record-level lease was still needed to decrypt the payload. The catalog authority and custody administrators are part of the trust boundary. [Inspection scope](INDEPENDENT_PACKET_INSPECTION.md)
* **Root and domain scope.** The file-backed root restored the full hierarchy and a 4,097-byte record. The wrong custody key failed recovery, and domain revocation survived reopening. The [offline master rotation](../citadel-keystore/OFFLINE_MASTER_ROTATION.md) supports a declared Linux local-pilot inventory. Hardware custody and an independent recovery operator remain deployment choices.
* **Deployment.** Both links passed fenced certificate rollover, and operator probes identified individual VM outages. Complete service recovery ran twice with fresh provider kernels and restored signing seeds, application data, current credentials and provider witnesses. An authorized clerk recovered the exact invoice while the revoked contractor and disabled provider remained denied. Fresh signatures after grant withdrawal reopened the original invoice. Docker Compose, systemd and Kubernetes restarts also passed their separate Redis-backed checks. All ran on one physical Ryzen host. Separate sites, independent operators, production storage and capacity still need deployment qualification.
* **Provider selection.** Both the pinned 0.3.3 build and the isolated 0.3.4 candidate matched the expected 60 ML-KEM cases and passed 10,000 randomized hybrid round trips each. These are functional checks. The release performance and private-byte timing decisions have distinct acceptance criteria.

The local stored-record comparison used 12 paired batches at each concurrency, 128 verified 1 KiB reads per arm per batch, and the bounds in TIMING.md. The identical-binary control passed at both 8 and 32 readers. With 0.3.4, the p95 upper bound and throughput lower bound were 1.085 and 0.932 at eight readers, and 1.016 and 1.007 at 32. The requirements are at most 1.10 and at least 0.95 respectively. The eight-reader throughput result was inconclusive. Keep the 0.3.3 pin. WSL used memory-backed data and journal paths and a disk-backed checkpoint. Production qualification requires the intended storage and workload. [Measured results and binary hashes](../gauntlet/receipts/api-decrypt/2026-12-08-stored-records.json)
