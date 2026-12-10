# Native API request limits

Each application instance admits at most 128 non-health request futures. After
credential authentication, rate charging and scope checks, each credential ID
admits at most 16 active requests. This includes global administrator credentials.
There is no admission queue. Credential saturation returns HTTP 503 with
`Retry-After: 1` and the usual `ApiError` object whose error is
`active request capacity exhausted for this API key`. Earlier IP, global and
credential rate charges remain consumed. Authentication and scope failures keep
their existing precedence. The exact `/health` path is exempt.

The credential permit covers body collection and endpoint execution until a
response is produced. Completion, endpoint errors, cancellation and the outer
30-second cooperative deadline release the permit. A dropped future does not undo
started side effects or stop detached/blocking work. Response-body streaming and
transport connections are outside both active-handler limits.

`credential_admission.rs` owns the bounded active-count map and its RAII permits.
It accepts only the credential ID supplied by authentication, not a caller header
or a list of authorized domains. A short synchronous mutex protects increments
and decrement-on-drop; it is never held across an await. Poisoned accounting
denies admission. At most 128 active identities are tracked; entries disappear
when their last permit is dropped. These counts are separate from rate buckets,
so idle rate cleanup cannot reset live request accounting.

The limit reduces one credential's ability to occupy every handler. By default, multiple
credentials in the same tenant do not share this budget. It is not a tenant quota,
a distributed limit, a total-memory bound or guaranteed fairness. Counts reset on
process restart; they are not persistent billing or operation records. Limits
are fixed in this profile. Retry hints do not guarantee capacity or make retrying
a mutation with an unknown outcome safe. Reconcile persisted state first.

Functional evidence uses disposable in-process routers and pending-body fixtures,
plus concurrent admission contenders and a paused-clock deadline control. It is
not live-network capacity, latency, throughput or soak qualification. Existing
2 MiB body, IP/global/credential rate and 128-handler controls continue to apply.

## Shared tenant concurrency

Set `CITADEL_TENANT_ADMISSION_JSON` to an operator-controlled array to enable
per-instance shared tenant budgets. For example:

```json
[{"tenant":"billing","max_active":4,"credentials":["ck_writerid","ck_readerid"]}]
```

Use the actual credential IDs returned by provisioning, never bearer secrets.
Assign **every** intended caller, including an administrator, before restarting
the service. An unmapped valid credential receives 403 even when its scopes allow
the operation. An empty configured array denies all authenticated operations.
An absent setting preserves default behavior. Health remains available.
Duplicate membership, invalid limits and malformed configuration prevent startup.
Admission is charged after scope verification and before reading the request body.

When one tenant fills its budget, another credential assigned to that tenant
receives 503 and Retry-After. Other tenants can still use their available capacity
subject to the shared ingress limits. Per-credential limits continue to apply.
Mappings take effect at process start. The operator must configure every replica;
each replica has its own counters. This limits simultaneous requests within a
process and measures neither completed operations nor billing usage.

Use the optional `operation_limits` field to limit simultaneous requests of a
particular kind within a tenant's overall allowance. For example, with
`"max_active":4` and `"operation_limits":[{"scope":"record-write","max_active":2}]`,
two in-flight record writes leave capacity for other operations. Classification
uses the permission required by the route, including when an administrator calls
it. Scopes without a separate limit share the tenant's overall allowance.
Each scoped limit must be positive, unique and within the overall allowance.
This setting counts requests at admission. Background work and offline CLI
operations have separate execution paths.
