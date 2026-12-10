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

The limit reduces one credential's ability to occupy every handler. Multiple
credentials in the same tenant do not share this budget. It is not a tenant quota,
a distributed limit, a total-memory bound or guaranteed fairness. Counts reset on
process restart; they are not persistent billing or operation records. Limits
are fixed in this profile. Retry hints do not guarantee capacity or make retrying
a mutation with an unknown outcome safe. Reconcile persisted state first.

Functional evidence uses disposable in-process routers and pending-body fixtures,
plus concurrent admission contenders and a paused-clock deadline control. It is
not live-network capacity, latency, throughput or soak qualification. Existing
2 MiB body, IP/global/credential rate and 128-handler controls continue to apply.
