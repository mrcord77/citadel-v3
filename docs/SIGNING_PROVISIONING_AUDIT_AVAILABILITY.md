# Creation status audit availability

Creation status uses a nonblocking audit-health check so it can withhold a result promptly while an audit append is blocked. A healthy chain whose lock is owned by a writer reports `WouldBlock`. A chain latched after a failed append reports a different error. Both retain HTTP 503 and withhold the operation result.

The creation-status response now identifies temporary lock contention as `audit persistence busy; retry status polling`. An actual append failure still returns `audit persistence unavailable; operator recovery required`. Other routes, including decrypt, retain their existing response semantics.

The signing-provisioning campaign previously assumed the first GET after `/health` must succeed. `/health` indicates server readiness, not that every audit write has released the chain lock. The corrected harness permits five seconds of retries only for the explicit busy response, records each attempt, never repairs/restarts between attempts, and fails on all other 503 responses. It verifies that polling leaves the reservation bytes and retained private-material fingerprint unchanged before resuming creation. The deliberate blocked-append 503 control and all signature verification, caller-loss, authorization, duplicate creation, revocation and exact-material checks remain required.

The original CI miss is retained as run 48732076163, job 149803565532, at `cut-mldsa87` after restart. Source establishes that transient contention can produce that old error body; the original job alone does not distinguish contention from a latched failure. Fresh diagnostic qualification must therefore retain per-poll results. A busy result followed by success in the same process establishes temporary contention; a persistent failure remains a failed campaign. Neither outcome warrants weakening audit persistence.

This is a status availability/fixture repair, not evidence of a cryptographic signing failure or completion of independent provider validation. See the dedicated Signing provisioning qualification workflow and its exact-source artifacts for runtime results.

## Retained credential authority bootstrap

The archive-recovery fixture first starts with the ordinary native credential table, stops the service, and moves that exact generated table to the separately retained credential path. Only then does it enroll CITADEL_API_KEYS_PATH for later starts and package the authority. An explicitly configured missing credential file continues to be a fail-closed startup error; the service is not changed to recreate it. The original failure at 4ae10e1 was this fixture initialization error, before any signer operation.

The restored archive reader permits bounded retries only for the explicit busy-audit status response, records attempts, and verifies that polling does not change reservation bytes or retained signing material. Every blocked FIFO refusal retains and asserts the busy response. This profile covers eight default software signing families in a new native directory with the old source path absent; same-runner directory isolation is not physical-host or detached-disk validation.

## Fault placement barrier

Before replacing the audit file with a FIFO, each signing interruption now observes a new completed ExpirationCheckRun audit record after that process starts, then performs the existing authorized parent GET. This separates the background startup append from the append deliberately blocked for key creation; otherwise the startup writer can own the FIFO first and prevent creation from ever reaching the intended post-material boundary. The before/after record counts are retained in each cut. A missed startup or material boundary still fails rather than being retried as a success.

## Excluded archived identities

Native restore intentionally excludes a key withdrawn in the separately retained revocation/destruction/retirement history. Its completed creation reservation still exists. Creation retry now checks that retained whole-key exclusion explicitly and returns409 without releasing an identity or generating replacement material. Unknown missing/corrupt material and unavailable authority still return503. Per-version destruction alone is not a whole-key exclusion. This fixes the response classification rather than teaching the fixture to accept arbitrary unavailability.
