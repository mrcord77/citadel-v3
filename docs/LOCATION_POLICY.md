# Logical named-handle execution locations

Citadel can optionally admit named workload handles only on explicitly configured logical execution locations. A primary node serves the handle's home-location path. A cold-fallback node can serve that same path only when its asserted execution location is explicitly listed for that exact tenant and ring. The native key identity and software ciphertext format remain unchanged.

This profile controls admission to native workload handle provision/get/encrypt/decrypt routes. It is not a physical residency guarantee. Location names come from protected operator configuration, not GPS, source IP, host attestation or a cloud provider's regional evidence. The two-VM rehearsal runs on one physical host. Google documents physical confinement of its regional KMS key material; this feature does not establish an equivalent property. [Cloud KMS locations](https://docs.cloud.google.com/kms/docs/locations)

## Configuration

The existing `CITADEL_KEY_HANDLE_POLICY` file accepts an optional `execution_admission` field:

```json
{
  "deployment_location": "lab-a",
  "grants": [
    {
      "principal": "ck_workload",
      "ring": "tenants/11111111111111111111111111111111/projects/billing/locations/lab-a/key-rings/invoices",
      "parent_key": "22222222222222222222222222222222"
    }
  ],
  "execution_admission": {
    "provider": "native-software-aes256gcm",
    "role": "primary",
    "routes": [
      {
        "ring": "tenants/11111111111111111111111111111111/projects/billing/locations/lab-a/key-rings/invoices",
        "fallback_locations": ["lab-b"]
      }
    ]
  }
}
```

Replace the example identities with existing native identities and protect the configuration against unauthorized modification. The explicit principal/ring/parent grant, credential scope/domain, key state, current revocation and provider material checks still apply. A route for another tenant or ring does not confer admission merely because it uses the same location name.

Only `native-software-aes256gcm` is supported: these handle operations actually use Citadel's native software AES-256-GCM implementation. This describes execution, not root-key custody. A hardware-protected wrapping root would not turn the leaf AES operation into an HSM operation. Unknown provider names and roles are rejected at startup rather than downgraded to software. The profile has no external-provider adapter or hardware-attestation claim.

For a cold-fallback node, keep the original home ring and grant, set `deployment_location` to `lab-b`, and set `role` to `fallback`. A primary role at `lab-b` cannot implicitly serve the `lab-a` path. A fallback role at unlisted `lab-c` is denied. The original logical resource path continues to contain `lab-a`; that name does not prove where execution physically occurs.

The configuration contains at most 256 exact ring routes and 32 unique fallback locations per route. Home and fallback locations must differ. The whole policy is bounded to 1 MiB. Existing configurations without `execution_admission` retain their original same-location rule.

## Failure and operating procedure

Strict profiles pin the entire configured policy bytes at startup. On Linux, policy reads open a non-following, nonblocking descriptor first, require that descriptor to name a regular file, and bound reads to 1 MiB plus the rejection sentinel. Symlinks, directories, FIFOs and sockets are refused; a FIFO with no writer cannot stall admission. Other platforms retain the existing pathname guard and do not receive this Linux descriptor-race qualification. At each named-handle admission, a missing, changed, non-file or oversized policy returns HTTP 503. A valid but non-admitted location/ring returns HTTP 403. There is no implicit alternate provider or location. An unavailable parent KEK refuses provisioning and software operations with HTTP 503 rather than creating a replacement key. Explicit fallback admissions produce an application log with the logical home, asserted execution location and software execution provider.

Policy checks occur at request admission. They do not cancel already admitted operations. Drain and stop nodes when changing their trust or location policy. Restoring the original pinned bytes admits the original policy again; policy monotonicity and rollback protection across process restarts are not provided by this file fingerprint. The operator's configuration and deployment-location assertion remain trusted inputs.

Cold fallback is an explicit, fenced procedure:

1. Stop and fence the primary. A network timeout or unhealthy probe alone does not prove the primary stopped.
2. Retain a current native recovery package and its separately retained software custody, credentials, revocation journal and checkpoint. Preserve the latest AES usage authority as well as key material.
3. Restore that package onto the approved fallback node and configure its explicit fallback role.
4. Verify the original handle identity and original message, then allow new operations. Preserve the fallback's new state before any failback.

This feature does not perform automatic routing, state replication, distributed fencing, active-active nonce-budget coordination or safe failback. It does not constrain the physical placement of copies, backups, logs or network traffic. Those remain separate G35 work.

## Scope boundary and qualification

Give protected workloads only the existing `key-handle` scope and their explicit named grant. Returning a native key ID does not authorize that workload to use a generic native endpoint. Broader separately authorized native API credentials remain outside this profile: the test deliberately verifies that a global administrator can use the generic native decrypt endpoint even on a logically blocked handle node. Therefore this is not a universal key-level location lock, and deploying it alone does not satisfy full residency policy.

Run `scripts/security/location_admission.py` with `--prepare-package` and then `--restore-package`. The real process tests cover exact original bytes, stable restored identity, approved fallback performing new software operations, wrong location/role/ring, unsupported providers, missing/changed/nonregular policy (including a FIFO without a writer), unavailable real parent material, unchanged denied state and the broader-native boundary control. Host execution uses sequential processes. Enable `CITADEL_VM_LOCATION=1` in `clean_restore_vm.sh` to execute the primary in one guest and restore in a different boot with its source disk detached. The restore script requires different boot IDs in that mode. Private recovery material stays in the retained VM disks, outside the shareable evidence ZIP.

When a named resource policy is also enabled, the approved fallback still checks inherited denials. The combined rehearsal denies provision, encrypt and decrypt on a denied ring, restarts the fallback and confirms that the denial persists. After the operator restores access, the same handle opens the original invoice.
