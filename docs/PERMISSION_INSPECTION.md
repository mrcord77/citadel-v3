# Native key permission inspection

`POST /api/v2/kms/keys/{id}/test-permissions` returns the caller's current grants for one native key. The caller supplies `{"permissions":["data-encrypt","data-decrypt","read"]}`. The response contains a sorted subset and `basis: current-credential-domain-resource-policy`.

Supported permission names are `read`, `manage`, `data-encrypt`, `data-decrypt`, `sign`, `asymmetric-decrypt`, `mac-sign`, `mac-verify`, `record-read` and `record-write`. Requests accept at most ten distinct names. Unsupported names, duplicates, invalid key IDs and unknown fields return 400. The operation evaluates the authenticated caller only. A missing key or a denied domain or inherited resource policy returns an empty subset. Unavailable credential, key or policy authority fails closed.

The operation reopens the live credential authority after collecting the body. It intersects current permissions with the authenticated request context, checks the credential's validity and domain restrictions, and calls the same native domain and inherited-policy gates as actual operations. An authorized caller may inspect their grants with any existing scope. Inspection uses the read admission/rate category and ordinary request, audit and authentication controls. It performs no cryptographic operation and does not consume key usage or change key material.

Pinned workload access tokens can inspect their own `record-read` and `record-write` grants. The result is restricted by the signed token's scope, its current backing credential and its validity. Adding a scope to the backing credential cannot add it to an already issued token. The existing record routes retain their route-specific token checks. Revoking the backing credential blocks both inspection and record access.

The result describes permission at the observation time. Key purpose, algorithm, lifecycle state, version availability, usage limits, custody health and application record/context checks still run when the actual operation executes. A reported scope does not reserve capacity or grant a reusable capability. Native key inspection covers the existing software native authorization path. Named-resource IAM mutation, permission inspection on other resource types and provider-specific policy remain separate capabilities.

The live role campaign compares inspection with 252 actual operations across fourteen credential roles and two tenants. Compatible cryptographic operations recover exact invoices or independently verify their results. It checks that inspection leaves native metadata unchanged, rejects unsupported or third-party queries, returns an empty subset for a missing key, and denies a credential revoked after authentication while its request body was withheld. The inherited-policy campaign compares allow, ancestor deny, peer allow, wildcard administrator deny and missing-policy behavior. The workload campaign verifies signed scope intersection, foreign domains, issuer/audience/signature failures and revoked backing identities.

Run the campaigns against the same built binaries.

```sh
python3 scripts/security/tenant_operation_roles.py API CLI roles.json --permission-inspection
python3 scripts/security/resource_policy_recovery.py API CLI policy.json
python3 scripts/security/workload_tokens.py API --tenant-admission
```

The last command requires the `workload-tokens` API feature. Receipts identify the executed binary. A successful campaign qualifies its recorded build and environment.
