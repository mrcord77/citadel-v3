# Creation status audit availability

Creation status uses a nonblocking audit-health check so it can withhold a result promptly while an audit append is blocked. A healthy chain whose lock is owned by a writer reports `WouldBlock`. A chain latched after a failed append reports a different error. Both retain HTTP 503 and withhold the operation result.

The creation-status response now identifies temporary lock contention as `audit persistence busy; retry status polling`. An actual append failure still returns `audit persistence unavailable; operator recovery required`. Other routes, including decrypt, retain their existing response semantics.

The signing-provisioning campaign previously assumed the first GET after `/health` must succeed. `/health` indicates server readiness, not that every audit write has released the chain lock. The corrected harness permits five seconds of retries only for the explicit busy response, records each attempt, never repairs/restarts between attempts, and fails on all other 503 responses. It verifies that polling leaves the reservation bytes and retained private-material fingerprint unchanged before resuming creation. The deliberate blocked-append 503 control and all signature verification, caller-loss, authorization, duplicate creation, revocation and exact-material checks remain required.

The original CI miss is retained as run 48732076163, job 149803565532, at `cut-mldsa87` after restart. Source establishes that transient contention can produce that old error body; the original job alone does not distinguish contention from a latched failure. Fresh diagnostic qualification must therefore retain per-poll results. A busy result followed by success in the same process establishes temporary contention; a persistent failure remains a failed campaign. Neither outcome warrants weakening audit persistence.

This is a status availability/fixture repair, not evidence of a cryptographic signing failure or completion of independent provider validation. See the dedicated Signing provisioning qualification workflow and its exact-source artifacts for runtime results.
