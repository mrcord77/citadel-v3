# Repeated credential revocations under live read/write traffic

Recorded before the pilot and confirmation on December 9, 2026. Baseline source for the rehearsal is 1f3bfc5c56df2c37b5bea344ca1197f9b2fad761. Use its measured, optimized Rust product ae136bdd9bf04f98656fe3450926b97d6c4d0596. API SHA-256 51dc3f763c62facfea2031ef91a689e7ca99a2a7ba09b02f670b310cbed24a1e. CLI SHA-256 51a4054a37381c9322c9867dbba768d7a20841a35baa1c880b1f78a470a389c4. File-backed custody, shared synchronous NFS authority, separate checkpoint, separate private service identities. One physical host, isolated KVM/TAP guests and C-backed disks.

## Design

A small pilot may check instrumentation. Keep it separate and record any corrections before confirmation. Confirm with two freshly provisioned three-VM trials. Each has 480 seconds of ordinary mixed HTTP traffic on each replica, four clients per service, seeds 90701 and 90702. Warm up for at least 20 seconds before issuing the first measured revoke. Each trial revokes 32 distinct, preprovisioned, active scoped readers, one at a time. Alternate writer role, starting on the first replica in run 1 and the second in run 2. Preserve all attempts and failures. Verify actual binary hashes and independent boots.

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
