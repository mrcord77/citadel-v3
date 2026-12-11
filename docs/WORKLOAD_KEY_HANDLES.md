# Native workload key handles

An operator can grant one verified API credential permission to request and use
an AES-256-GCM key within an existing tenant, project, location and key ring.
Citadel creates the native key under the configured active KEK. The workload
receives a stable handle and the public key ID. Private material stays in the
native keystore, wrapped through its existing hierarchy.

This profile uses the file catalog and its single-writer lease. Each handle
belongs to one credential identity. Names are unique within a ring. Repeating
the same request resumes that handle and returns the same key. Creating a new
credential identity requires an operator grant and its own handle name.

## Configure a workload

Create and activate the Root, Domain and KEK. Register the Domain as a tenant,
then create its project, location and ring through the resource API. Issue a
credential with only `key-handle` scope and the intended Domain in
`allowed_domains`. Retain its returned `key_id` for the operator policy.

Set `CITADEL_KEY_HANDLE_POLICY` to an operator-owned JSON file before starting
the service. The configured file is read and validated at startup.

```json
{
  "deployment_location": "lab-a",
  "grants": [
    {
      "principal": "ck_REPLACE_WITH_CREDENTIAL_ID",
      "ring": "tenants/REPLACE_DOMAIN_ID/projects/billing/locations/lab-a/key-rings/invoices",
      "parent_key": "REPLACE_WITH_ACTIVE_KEK_ID"
    }
  ]
}
```

Replace each placeholder with the actual resource or credential ID. The KEK
must belong to the tenant in the ring name. The workload supplies no parent,
algorithm or location override. An empty or absent grant denies access. Remove
the grant and restart to withdraw this mapping permission. Credential and key
revocations take effect through the existing retained authority.

The optional [logical location policy](LOCATION_POLICY.md) adds exact-ring primary
and approved cold-fallback admission for this software path, including pinned-file
checks. It does not establish physical residency or constrain separately authorized
generic native APIs. Existing configuration above retains same-location behavior.

Use the workload credential with these requests. Replace the resource path
parameters with their actual values.

```text
POST /api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}/key-handles/{handle}
{}

GET /api/v2/kms/tenants/{tenant}/projects/{project}/locations/{location}/key-rings/{ring}/key-handles/{handle}
```

A successful response includes `name`, `key_id`, `purpose` and `state`. The
purpose is `symmetric-encryption` and the returned state is `ready`.

Append `/encrypt` or `/decrypt` to the handle path to perform managed AES
operations. Their bodies and ciphertext format match the documented
`symmetric-encrypt` and `symmetric-decrypt` operations. The dedicated
`key-handle` scope grants access through the matching handle. General key
generation, key listing and direct AES routes require their existing scopes.
The service rechecks the credential authority, exact grant, parent and
deployment location for each handle request.

## Interruption and recovery

Citadel durably reserves the handle and a random key identity before generating
material. A process failure can leave a pending reservation or a pending native
key. A retry resumes the reserved identity, activates it and publishes the
ready handle. Concurrent requests are serialized by the file catalog lock.
Existing material is preserved. A ready handle with missing material returns
an unavailable error and requires recovery of the original material.

The resource catalog moves to schema 3 when the first handle is reserved.
Existing schema 1 and 2 catalogs retain their original serialization while the
handle map is empty. A named handle blocks metadata retirement of its key.
Older binaries that do not support schema 3 require a compatible recovery plan.

Stop the service and run `citadel backup create-native OUTPUT`. The resulting
version 3 package authenticates the matching native keys and resource catalog
together. Run `citadel backup restore-native PACKAGE` against a fresh data
directory to restore both. An interrupted restore fences service startup and
resumes with the same package. The independently retained credential authority,
current journal and checkpoint, custody key and deployment policy stay under
operator control. [Native recovery workflow](NATIVE_RECOVERY.md)

The earlier standalone backup commands retain their key-only format. Their
historical catalog attachments remain relevant when recovering those older
artifacts. New native packages contain their catalog internally.

The deployment location is an operator-declared boundary enforced by the
service. A service configured for another location refuses these handles.
Physical residency, location attestation, remote custody and automated
cross-region provisioning require additional deployment controls. PostgreSQL
catalog mode rejects this provisioning configuration.

## Replay the functional checks

```sh
cargo test --locked -p citadel-api provisioning::tests
cargo test --locked -p citadel-keystore reserved_provisioning
cargo build --locked -p citadel-api -p citadel-cli
sudo python3 scripts/security/key_handle_provisioning.py \
  target/debug/citadel-api target/debug/citadel handles.json
```

The fixture verifies concurrent provisioning, exact binary invoice recovery,
separate-principal and location denial, loss of the caller before handle
publication, preservation of the reserved key, missing-material refusal and
stale recovery with current revoked-key and revoked-credential denial. Its
result retains every interruption attempt. The VM runner supports
`CITADEL_VM_KEY_HANDLES=1` to execute the same fixture under a separate guest
kernel. All local VMs still share one physical host.

Handle publication preserves newer catalog schemas, including schema 4 general creation reservations. The dedicated key-handle permission remains separate from general manage-scoped key creation. [General creation retries](GENERAL_KEY_CREATION.md)
