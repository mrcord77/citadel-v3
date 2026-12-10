# KMS resource collections

The `/api/v2/kms/tenants` API adds durable metadata for tenants, projects, locations and key rings. Each tenant ID must equal an existing active Domain key ID. Existing key IDs, envelope formats and `/api/keys` operations retain their current contracts. The `tenant_id` field makes the Domain binding explicit.

| Collection path | Item path |
|---|---|
| `/api/v2/kms/tenants` | `/api/v2/kms/tenants/{tenant}` |
| `/api/v2/kms/tenants/{tenant}/projects` | `/api/v2/kms/tenants/{tenant}/projects/{project}` |
| `/api/v2/kms/tenants/{tenant}/projects/{project}/locations` | `/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}` |
| `/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings` | `/api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}` |

Collection paths accept POST and GET. Item paths accept GET and PATCH. Creation requires a pre-existing metadata parent. The tenant metadata itself binds to an active Domain key. Locations identify logical operator-selected namespaces. A location name establishes no physical residency guarantee. Assigning existing cryptographic keys to rings requires the subsequent key-resource contract.

POST accepts `{"id":"accounts","labels":{"team":"finance"}}`. IDs are immutable, contain 1–63 lowercase ASCII letters, digits, underscores or hyphens, and start with a letter or digit. The returned `name` includes the complete hierarchy without the `/api/v2/kms/` prefix. IDs can recur under different parents because full resource names identify their scope. A repeated create returns HTTP 409.

GET on a collection returns `resources` and `next_page_token`. `page_size` defaults to 50 and accepts 1–100. Send the returned token as `page_token` on the same collection. Pages use ascending resource IDs. Concurrent additions before a consumed token may require a new listing from the beginning. Tenant listings filter the caller's allowed Domain IDs and active Domain keys. Nested listings authorize the requested tenant before returning any entries.

PATCH accepts `{"expected_revision":1,"labels":{"team":"claims"}}` and replaces the complete label map. A successful patch increments `revision`. Concurrent updates with the same expected revision produce one success and HTTP 409 for stale updates. Identity, parent, tenant and kind fields are immutable. Unknown request fields are rejected. Each resource accepts at most 32 labels, label keys obey the ID rules and values contain at most 256 UTF-8 bytes.

Reads require `read` or `admin`. Creation and patch require `manage` or `admin`. Each operation reloads the caller's active credential and its scopes and Domain restrictions from the current credential authority. Cross-tenant access is denied. Global administrators may access every registered active Domain. A revoked or destroyed Domain refuses nested operations.

Credential rollback protection follows the deployment's existing authority profile. Restoring an older internal `api-keys.json` can restore an older credential state. Deployments that require retained revocation across restore use the external credential authority and its independently retained checkpoint. A metadata catalog restore must preserve that authority arrangement.

The file profile stores one versioned catalog in `resource-collections.json` under `CITADEL_DATA_DIR`. The existing service directory lease establishes the single writer. Catalog mutations serialize, write an owner-private temporary file, fsync, rename and sync the parent directory on Unix. An uncertain persistence result makes the catalog unavailable until restart reloads disk state. Startup rejects malformed catalogs, unknown schema versions, inconsistent identities and missing parents. This catalog has a 10,000-resource and 16 MiB bound. File-profile multi-host transactions remain part of A4.

Run the functional scenario against a fresh compiled API executable:

```sh
python3 scripts/security/resource_collections.py target/debug/citadel-api
```

The scenario verifies a complete hierarchy, bounded pages, wrong-tenant and wrong-scope denials, competing patches, restart identity and labels, credential revocation, and refusal to overwrite an invalid catalog. It uses disposable directories and random credentials. The supplemental [OpenAPI contract](../scripts/security/kms_collections_openapi.yaml) describes these routes independently of the legacy API contract.
