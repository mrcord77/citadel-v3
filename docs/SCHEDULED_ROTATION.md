# Explicit scheduled version rotation

Set `CITADEL_ENABLE_SCHEDULED_ROTATION=1` when starting the API to enable explicit one-shot version rotations. The default and `0` disable submission, status reads and execution. Persisted due jobs wait until an enabled process starts again. Other values refuse startup. The ordinary primary, version-state and manual rotation APIs retain their existing contracts.

`POST /api/v2/kms/keys/{id}/rotation-schedule` requires `manage` or `admin` in the native key's Domain. Read the current `primary_revision` from `GET /api/v2/kms/keys/{id}/primary`, then submit a stable operation ID, that revision, and a timestamp:

```json
{"operation_id":"invoice-rotation-001","expected_revision":4,"rotate_at":"2026-12-11T08:00:00Z"}
```

The response is HTTP 200 with `key_id` and `schedule`. Scheduling consumes a primary revision without generating a version. The record contains the original `expected_revision`, accepted `scheduled_revision`, `rotate_at`, issuer credential ID, expected activation timestamp, status and optional result. Status starts as `pending`. At the due time, a successful operation creates and selects one new version and stores `completed`, `result_version` and `result_revision` in the same metadata replacement. Existing ciphertext retains its historical version and remains readable while its version and wrapping hierarchy remain authorized.

Repeat the same POST with the original operation ID, timestamp and expected revision to reconcile a lost response. An exact retry by the same currently authorized issuer returns the retained pending, completed or blocked result. Changed parameters or owner conflict with HTTP 409. Each key retains its latest schedule. A pending schedule must reach a terminal state before another operation can be accepted. When a later schedule replaces a terminal record, the earlier result must be retained by the caller if needed for history. Acceptance advances the primary revision, so an old request cannot resubmit against a superseded revision.

`GET /api/v2/kms/keys/{id}/rotation-schedule` requires `read` or `admin` in that Domain and returns the same envelope. Its `schedule` is null when no job exists. Inaccessible keys return HTTP 404. Missing scope returns 403, inactive credentials return 401, invalid JSON returns 400, and storage or authority failure returns 503. When scheduling is disabled, authenticated requests receive 404 with `{"error":"scheduled rotation disabled"}`. A blocked job is a retained outcome in an HTTP 200 envelope. It has `status:"blocked"` and a generic `failure`, and generates no version.

The worker checks the issuer's current active credential, manage permission, Domain access and StateEnforcer decision before running a due operation. Revoked or disallowed issuers produce a blocked outcome. Temporary credential, audit or revocation-authority unavailability leaves the job pending for retry. The keystore checks the accepted primary revision and activation identity again under its mutation lock. Changes that supersede the accepted native state block the job. Execution and denial use both operation ID and accepted schedule revision, so a stale worker cannot modify a newer schedule that later reused an operation ID.

An enabled service inventories persisted schedules once at startup. New submissions update an in-memory queue. The worker wakes each second and selects at most 64 due keys in round-robin order; recurring failures cannot monopolize the first batch. The timestamp specifies when an operation becomes eligible. Host availability, key generation, custody providers and queue load determine actual completion time. The system clock is part of the deployment's trusted configuration.

This profile uses the existing single-writer keystore. Metadata publication and audit append remain separate. Restore can roll back schedule and primary metadata, and older executables discard fields they do not understand. Retain qualified state and use compatible writers. Distributed execution, recurring policy-driven schedules, cancellation and archived operation history require additional lifecycle work.

The live [restart scenario](../scripts/security/scheduled_rotation_recovery.py) exercises discarded responses, abrupt exits, disabled restart, exact replay after completion, original and rotated messages, and a revoked issuer. The focused API tests exercise fair queue selection, stale cleanup and disabled dispatch. The [OpenAPI contract](../scripts/security/openapi.yaml) describes the request and status record.

To cancel a pending job, POST its `operation_id` and `scheduled_revision` to
`/api/v2/kms/keys/{id}/rotation-schedule/cancel` using a current manager in that
domain. The worker and cancellation use the same key lock. If cancellation wins,
the service persists `cancelled`, advances the revision and leaves the current
key version in place. An exact cancellation retry returns that result. If the
rotation already completed or another schedule replaced it, cancellation returns
409. Read the current schedule before deciding whether another change is needed.
