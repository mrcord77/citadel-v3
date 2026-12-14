# Shared tenant request windows

The optional `postgres-backend` build supports operator-defined request budgets shared by API replicas. This limits admitted authenticated requests per fixed database-clock window. Configure `CITADEL_TENANT_WINDOWS_JSON` with an array like the following.

```json
[{"tenant":"billing","window_seconds":60,"max_requests":100,"credentials":["ck_example"]}]
```

Each configured credential belongs to one tenant. Configuration supports up to 256 tenants and 4,096 credential IDs in 65,536 bytes. Tenant IDs contain ASCII letters, digits, underscores and hyphens. Windows range from 1 to 86,400 seconds and budgets from 1 to 1,000,000,000 requests. Configure every caller, including `ck_bootstrap` if the bootstrap administrator is used. A valid unassigned credential receives 403. Invalid credentials continue through the existing authentication checks and never allocate rows.

Explicitly initialize PostgreSQL replay using the existing operator procedure. Set `CITADEL_REPLAY_STORE=postgres`, the connection and namespace settings, the windows JSON and an existing `CITADEL_DATA_DIR`. Then enroll each replica while its API process is stopped.

```sh
citadel-api --init-postgres-tenant-windows
```

Initialization pins a canonical digest of tenant IDs, memberships, windows and budgets for the namespace. The command also writes a namespace/configuration binding into each replica directory. An enrolled replica refuses omitted configuration on restart. Retain this binding alongside the deployment settings when restoring an archive. The command can be repeated with the same configuration and preserves existing charges. A different configuration is refused. Runtime never initializes rows. Missing authority, unsupported schema, missing tenant rows, connection failures or inconsistent limits withhold admission. Runtime database credentials need SELECT on the schema/version and authority tables, and SELECT/UPDATE on `citadel_state.tenant_windows`. Reserve schema creation and enrollment for the operator database role.

Successful authentication and local concurrency admission precede the shared charge. A charge commits before endpoint execution and remains consumed if the endpoint refuses the request or a caller loses the response. Charges have no refund or retry identifier. This is a fixed-window request rate budget. Existing global, IP, credential rate and process-local concurrency controls also apply. Fixed windows permit a burst at either side of a boundary.

All replicas use the database clock after taking the tenant row lock. Restarting APIs preserves charges. A backwards clock crossing a window fails closed until time catches up. Restoring older database contents can restore older charges. Protect database backups and clocks according to deployment requirements. This feature provides request admission and does not claim an independently retained cryptographic invocation count.

`scripts/security/tenant_windows.py` exercises two actual API processes and a disposable PostgreSQL database. It checks concurrent exact admissions across credentials/replicas, independent tenants, unassigned callers, bounded rows, restart, idempotent initialization, configuration disagreement, database outage, liveness and a real elapsed database-clock rollover. It retains failed checks in the output report.

```sh
python3 scripts/security/tenant_windows.py --api target/debug/citadel-api --output tenant-window-evidence
```
