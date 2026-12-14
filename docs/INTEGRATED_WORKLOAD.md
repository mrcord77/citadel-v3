# Integrated stored-invoice workload

This rehearsal measures a billing application reading saved invoices and encrypting new ones while an operator rotates a data key, revokes a credential and creates an encrypted metadata backup. Two API services share the credential authority and checkpoint on a third Linux VM. Each API owns a separate file-backed key store. The fixture uses the ordinary API record path and the local master key. Results apply to that configuration on the tested host.

## What counts as a successful operation

- A saved-invoice read must return the exact plaintext for the selected ciphertext, including its embedded NUL and Unicode text.
- A newly encrypted invoice must decrypt with the expected context and associated data to the unique message that the client submitted.
- The wrong-domain and revoked credentials must receive the expected refusal without plaintext. A surviving credential must remain usable.
- Operators must change the active data-key version and preserve access to old ciphertext. A credential that worked before the measured revocation must subsequently fail on both replicas. The metadata backup must be usable for offline recovery.

The application retains its ciphertexts. The backup command archives key metadata. Schedule the backup after the key-version change has committed while invoice traffic continues. Keep the external credential and revocation authorities current during restore.

## Interpreting capacity

On December 9, 2026, two five-minute confirmations used four clients per service on an AMD Ryzen 7 9700X host with three KVM guests. Both services verified the release binaries inside their guests. The second run started from an extracted reviewer package on fresh disks. The [measurement receipt](../gauntlet/receipts/integrated-workload/2026-12-09.json) identifies the candidate and preserves the results.

| Confirmation | Verified HTTP requests | Combined requests/s | Saved-invoice p95 | Unexpected outcomes |
| --- | ---: | ---: | ---: | ---: |
| Feature checkout | 4,322 | 14.10 | 2.240 s | 0 |
| Extracted package | 4,461 | 14.44 | 2.244 s | 0 |

Every measured encryption had a matching exact readback. Both restores returned the pre-rotation and post-rotation invoices and denied both revoked credentials. The max/min ratios for throughput and saved-read p95 were 1.024 and 1.002, within the preset limit of 1.25. An earlier release pilot using a QEMU socket network had three ten-second read timeouts in 100 requests. The successful figures above apply to the isolated TAP bridge.

Clients use a closed loop. Each worker starts its next operation when its previous one finishes. Record encrypt and readback as separate HTTP requests, and count authorized business work separately from expected denials. Report durations including outstanding requests at shutdown. The combined rate needs a common host interval because the two guest clocks have separate origins.

Report request counts, response statuses, exact-content results, and p50, p95 and p99 latencies by operation. Measure growth of the application data files separately from the guest filesystem that also contains measurement logs and the backup. Guest emulation, the client running inside each service VM, virtual storage and the one physical host are part of the measured configuration.

## Replay

Use the input layout from the [distributed authority rehearsal](DISTRIBUTED_CREDENTIAL_AUTHORITY.md). Choose fresh output and disk directories for each attempt. For a KVM deployment, verify the host can create a KVM guest and that the selected disk directory is on the intended filesystem. Keep the authority, checkpoint and guest images private.

```sh
export CITADEL_VM_ACCEL=kvm
export CITADEL_VM_NETWORK=tap
export CITADEL_VM_DISK_ROOT="$FRESH_DISKS"
export CITADEL_A6_SECONDS=300 CITADEL_A6_CONCURRENCY=4 CITADEL_A6_SEED=90701
export CITADEL_A6_LIFECYCLE=1
unshare --net python3 scripts/security/sustained_credential_vm.py "$VM_INPUTS" "$NFS_TOOLS_ROOT" \
  "$API" "$CLI" scripts/security/distributed_credential_guest.py "$FRESH_OUTPUT"
```

Run this command from a Linux shell with permission to create the isolated network namespace, TAP interfaces and KVM virtual machines. The namespace has a private Ethernet bridge and no uplink.

For the low-concurrency baseline, use one client per service and disable the management actions. For confirmation, check two separately initialized runs with the same settings. The analysis verifies the per-request files against the hashes recorded by the controller.

```sh
python3 scripts/security/analyze_integrated_workload.py comparison.json \
  --pilot "$BASELINE" --confirmation "$FIRST_RUN" --confirmation "$SECOND_RUN"
```

## Stored-record capacity pilot

The hosted pilot uses the last promoted master 330d9eb and a candidate release build. Each of three separate runners uses a fixed plaintext size of 1 KiB, 64 KiB or 256 KiB. It runs 128 verified reads per batch with 1, 8, 32, 64 and 128 configured clients. Each runner measures the baseline against itself before comparing the two binaries. Each comparison has two pairs, with the first binary alternated. The order seed is 20261214. Every successful measured read must reproduce every original byte. A changed record ID must receive HTTP 400 with no plaintext, and the correctly bound read must still work.

The CSV files retain per-request latency, p50/p95/p99, verified throughput, server CPU, process peak RSS in KiB, and storage bytes written during each measured batch. Peak RSS covers the process lifetime. Storage bytes include the kernel's accounting and do not count fsync calls. These short pairs characterize hosted workloads. The independently preregistered 12-pair release gate still applies only to its original 1 KiB configuration. The pilot uses an unaudited software deployment on a shared runner and supplies no production latency or availability guarantee.

The first 1 KiB identical-binary pilot reached HTTP 503 at the 32-client tier and stopped before measuring the candidate. The follow-up also records unavailable responses and transport failures under load through each cohort. It still requires matching plaintext for every successful read, checks the wrong-record refusal and successful sequential reread, and marks the availability check failed if either arm lost a read. Throughput counts verified successful reads. Latency quantiles describe those successful reads. A cohort with missing reads cannot establish that the latency gate passed.

The reader-count experiment provisions either one scoped record reader or 16 distinct scoped readers in the same tenant. Round-robin request assignment is fixed across the two binary arms. The single-reader experiment measures the documented 16-active-request credential limit. The 16-reader availability check requires zero unavailable attempts on both binaries. CPU hardware and the resulting distribution of work on the hosted runner still limit this test. Raw status labels distinguish explicit per-credential or global admission responses from unclassified failures.

### Prospective 16-reader confirmation

Use the workflow's `confirmation` campaign for the 1 KiB stored-record endpoint. It compares pinned master 330d9eb against itself first, then against the candidate on the same hosted machine. Both binaries use 16 distinct, tenant-scoped readers, 8 and 32 configured clients, 128 measured requests per batch, 12 pairs, and seed 20261215. A failed plaintext, identity or authorization control stops the run. At both client counts, the tenth sorted paired p95 ratio must be at most 1.10 and the third sorted paired throughput ratio must be at least 0.95. At 32 clients the median of the candidate-arm batch p95 values must also be at most 250 ms. The same-binary control must pass first. A failed control makes the relative comparison inconclusive on that host. Retain the run and identify the failing condition before scheduling another.
