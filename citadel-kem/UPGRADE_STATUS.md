# Citadel upgrade register

This register tracks five distinct upgrade decisions for the experimental Linux HQC branch. Local custody and VM exercises use disposable records, credentials and witnesses.

| Item | Acceptance evidence |
| --- | --- |
| 1. Live project-key migration | [Staged live KEK migration](STAGED_LIVE_KEK.md). Prepare without changing the live key, approve both destinations, verify every retained version, interrupt and resume, then read an existing record byte for byte. A stale proposal, missing lease or revoked credential must fail. |
| 2. Request-bound release | [Request-bound release](REQUEST_APPROVAL.md). Both custodians approve the same independently trusted business request. Altering tenant, object, revision, operation, deployment or ciphertext must prevent publication. Retain the request and its verified receipts. |
| 3. Root and domain custody | Identify every wrapping dependency, recover with the intended root, check exact plaintext, deny recovery with the wrong root, and preserve revocation after reopening. See [custody scope](../citadel-keystore/ROOT_CUSTODY_SCOPE.md). |
| 4. Deployment qualification | Rehearse certificate rollover, outages, restore and denial on local hosts and guests. A separately administered deployment must repeat these checks with independent custody, retained audit records and agreed workload targets. |
| 5. ML-KEM provider selection | Run functional known-answer comparisons for the pinned and candidate releases. Require the same-binary control and candidate HTTP performance bounds on representative hardware. Keep the private-byte finding under the separate [timing decision](../TIMING.md). |

## Replaying the link rollover

On a disposable Linux test machine use the HQC-enabled Go service built by the repository CI.

```sh
sudo python3 citadel-kem/hqc/rollover_trial.py /path/to/citadel-kem /path/to/interop-client /path/to/client.mjs
```

The rehearsal issues a new client and server certificate for each provider, stops the old link, and starts the new listener with replacement pins. It checks denial during the outage, rejection of the retired client, rejection of the retired server pin, and exact equality of the provider public key before and after rotation. The independent sender also checks that the same encrypted message opens to its original bytes across the cutover. It uses one host, a test CA, two loopback ports per provider in succession, and the same underlying guarded provider process. Separate VM and stored-record tests cover other operating conditions.

## Local results on December 8, 2026

* **Live key conversion.** A two-version project key passed staged conversion with two local custodians. The existing records on both versions decrypted exactly after restart. A subsequent write also read back exactly. Moving the already protected project key to a new provider pair preserved both records after the original pair was disabled. Stale source metadata, a changed candidate, one approved provider, concurrent service access and a revoked reader each prevented the relevant operation.
* **Business approval.** Two distinct signatures bound a trusted request to both component leases. Changing the reviewed context or receipt blocked publication. The authorized HTTP read returned the original plaintext only when both leases were present. A custodian can independently hash the actual component ciphertexts in the prepared record before signing. Inspection under an already protected project key used its existing leases and refused a missing lease. A separate record-level lease was still needed to decrypt the payload. The catalog authority and custody administrators are part of the trust boundary. [Inspection scope](INDEPENDENT_PACKET_INSPECTION.md)
* **Root and domain scope.** The file-backed root restored the full hierarchy and a 4,097-byte record. The wrong custody key failed recovery, and domain revocation survived reopening. ExternalMaster rekey across all dependent backups and credentials would require a separate migration. Hardware custody and an independent recovery operator remain deployment choices.
* **Deployment.** Both provider links passed a fenced certificate rollover. A QEMU provider guest and the WSL API also exercised staged tenant migration, stale primary data, lease expiry and provider disable. Both kernels ran on the same physical Ryzen machine. Independent sites, operators, retained witnesses and production capacity remain unqualified.
* **Provider selection.** Both the pinned 0.3.3 build and the isolated 0.3.4 candidate matched the expected 60 ML-KEM cases and passed 10,000 randomized hybrid round trips each. These are functional checks. The release performance and private-byte timing decisions have distinct acceptance criteria.

The local stored-record comparison used 12 paired batches at each concurrency, 128 verified 1 KiB reads per arm per batch, and the bounds in TIMING.md. The identical-binary control passed at both 8 and 32 readers. With 0.3.4, the p95 upper bound and throughput lower bound were 1.085 and 0.932 at eight readers, and 1.016 and 1.007 at 32. The requirements are at most 1.10 and at least 0.95 respectively. The eight-reader throughput result was inconclusive. Keep the 0.3.3 pin. WSL used memory-backed data and journal paths and a disk-backed checkpoint. Production qualification requires the intended storage and workload. [Measured results and binary hashes](../gauntlet/receipts/api-decrypt/2026-12-08-stored-records.json)
