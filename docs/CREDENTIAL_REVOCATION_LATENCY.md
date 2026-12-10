# Repeated credential revocations under live read/write traffic

Recorded before the pilot and confirmation on December 9, 2026. Baseline source for the rehearsal is 1f3bfc5c56df2c37b5bea344ca1197f9b2fad761. Use its measured, optimized Rust product ae136bdd9bf04f98656fe3450926b97d6c4d0596. API SHA-256 51dc3f763c62facfea2031ef91a689e7ca99a2a7ba09b02f670b310cbed24a1e. CLI SHA-256 51a4054a37381c9322c9867dbba768d7a20841a35baa1c880b1f78a470a389c4. File-backed custody, shared synchronous NFS authority, separate checkpoint, separate private service identities. One physical host, isolated KVM/TAP guests and C-backed disks.

## Design

A small pilot may check instrumentation. Keep it separate and record any corrections before confirmation. Confirm with two freshly provisioned three-VM trials. Each has 480 seconds of ordinary mixed HTTP traffic on each replica, four clients per service, and the same base seed of 90701 in both trials. Replica one uses 90701 and replica two uses 90702 in each trial. Only the initial writer changes between trials. Warm up for at least 20 seconds before issuing the first measured revoke. Each trial revokes 32 distinct, preprovisioned, active scoped readers, one at a time. Alternate writer role, starting on the first replica in run 1 and the second in run 2. Preserve all attempts and failures. Verify actual binary hashes and independent boots.

For every target, establish successful exact plaintext reads on both replicas. Obtain an affirmative admin HTTP revocation acknowledgement, then immediately dispatch the first new request using that same credential to each replica in parallel. Require HTTP 401 with no plaintext from both and an exact successful read by a surviving credential. The traffic running on each service must continue to produce its expected messages and denials. A missing response, timeout, unverified request, unexpected status or plaintext returned to a revoked credential fails the functional requirement. Record how many unique revocations, read requests and denials were actually verified.

## Measurement and decision

Measure the admin HTTP round trip with the writer guest's monotonic clock. Separately, measure the interval from the host receiving the acknowledgement to the host observing both denial replies with its own monotonic clock. This includes the controller and guest-command round trips. Report nearest-rank p50, p95 and maximum by session; at n=32 p95 is the 31st sorted observation. Show writer roles and keep clock domains separate. These tests sample requests begun after acknowledgement. They cannot time the exact instant revocation became effective, or establish what happened to in-flight reads.

Provisional local engineering targets, selected for this rehearsal, require p95 admin HTTP acknowledgement at or below 2,000 ms and every acknowledged admin call below the existing 10,000 ms client timeout. Separately require p95 host time to observe both denials at or below 3,000 ms. Both sessions must pass each target for a campaign pass. The previous single-revocation measurements suggested a one-to-two-second scale per operation with orchestration; there is no deployment SLO provided by the owner. Report functional outcomes and these budgets separately. A newer threshold requires a new campaign. Keep work, reports and raw data on C.
Sample across the load window. Schedule trial starts 10 seconds apart after warmup; if one trial overruns, preserve actual times and issue the next when the preceding trial completes. Record actual elapsed times and keep post-ack probes immediate.

## Measured results

Across two fresh sessions, all 64 active reader credentials read their invoice on both replicas before revocation. After the writer acknowledged each revocation, all 128 first probes returned HTTP 401 without plaintext. Each of the 128 surviving-reader probes returned the exact invoice. The second session also recorded one unexpected HTTP 503 during ordinary invoice encryption. This fails the preset requirement for every background request to succeed as expected. Both sessions met the local timing targets.

| Run | Revocations | Mixed verified / attempted | Admin ack p50 / p95 / max | Both denials observed p50 / p95 / max |
| --- | ---: | ---: | ---: | ---: |
| confirmation01 | 32 | 14,048 / 14,048 | 504 / 901 / 1,072 ms | 709 / 1,140 / 1,146 ms |
| confirmation02 | 32 | 15,205 / 15,206 | 507 / 820 / 916 ms | 754 / 945 / 3,411 ms |

The failed request was an authorized encryption on the first replica of session 2, 479.608 seconds into the load window and 146.127 seconds after that guest's last healthy-reader probe. It returned HTTP 503 in 26.23 ms. Three other encryptions starting within 150 ms succeeded. The retained row and service log do not identify which dependency caused the 503. The request was not retried.

The acknowledgement is an end-to-end HTTP client measurement at the writer. The second interval includes the controller dispatching two requests and learning their results. Each guest-local control request overlapped verified background traffic on that replica. These measurements cover sequential administrative writes under sustained mixed traffic on one physical host and one NFS-backed authority.

[Public measurement receipt](../gauntlet/receipts/integrated-workload/2026-12-09-repeated-credential-revocation.json).

## Diagnostics build and locked reopen

A second matched campaign on the diagnostics build (API SHA-256 `8685ea3f49506e417515c7aaff7a1d9a9e15df6618b9df3eb1e6b45fa284ff4a`) verified 34,280 of 34,281 background requests. A wrong-domain read on replica two returned 503 instead of the expected 400 and disclosed no plaintext. The recovered service log recorded a credential snapshot lookup returning OS error 2. That stage included both the credential file and its retained checkpoint. This observation identifies the failed operation on this build only. The underlying filesystem event and the earlier ordinary-encryption 503 remain unattributed. An extra session with a different base seed verified 14,715 of 14,715 requests and is outside the matched pair. [Diagnostic campaign receipt](../gauntlet/receipts/integrated-workload/2026-12-09-credential-lookup.json)

The revised API handles a missing lookup on the distributed authentication read path by taking the publisher's shared lock and reopening both current inputs once. A successful read still checks the current checkpoint. Other errors and a second miss fail the request. The adjustment does not repeat the HTTP request, a mutation or a plaintext-producing operation. Operator messages distinguish the credential-file and checkpoint lookups.

Two final 480-second sessions on the repaired API verified 17,204/17,204 and 16,725/16,725 background requests. All 64 revocations succeeded, both replicas denied the first post-acknowledgement request in all 64 trials, and both surviving readers returned the expected message each time. Admin acknowledgement p95 was 575 and 681 ms. The host observed both denials at p95 of 837 and 924 ms. The API executable SHA-256 was `65b4eb025b5b3be2a6899746622c4fcbdf79c507e84e40327d9fb7618f7983e9`, built from `2057f35`. The controlled publication and outage test passed 20 checks. These results qualify the bounded reopen for this setup; they do not establish the frequency or cause of other failures on other storage.

[Repaired release workload and recovery receipt](../gauntlet/receipts/integrated-workload/2026-12-09-locked-reopen.json).
