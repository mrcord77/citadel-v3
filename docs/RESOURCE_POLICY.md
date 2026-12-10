# Inherited denials for the native software API

This optional profile lets an operator withdraw a principal's use of an entire named project, location or key ring. Other principals keep their existing permissions. Enable it on a single-writer file-backed service after binding its workload keys to their named resources.

Set `CITADEL_RESOURCE_POLICY_PATH` to the absolute path of the retained JSON file outside the data directory. Install the file in an operator-controlled directory that the service can read. Give the service no write access to the file or its parent directories. Replace it atomically and increase the positive integer revision with every update.

```json
{
  "revision": 1,
  "rules": [
    {
      "resource": "tenants/TENANT_ID/projects/billing",
      "principal": "CREDENTIAL_ID",
      "effect": "deny"
    }
  ]
}
```

Substitute the actual tenant and credential identifiers. A rule matches the resource itself and descendants at a path-component boundary. The principal may be a credential ID or `*`. Optional RFC 3339 timestamps `not_before` and `expires_at` bound the rule's active interval. The start is inclusive and the end is exclusive. A matching active deny takes precedence in every rule order. A child allow leaves all existing scope and tenant restrictions in force.

The running process detects a decrease in revision or different bytes under the same revision. On restart it reads the operator's current file. Preserve and independently protect that file along with the credential and revocation authorities. Restoring the keystore alone cannot restore these authorities. The audit records include the policy revision, content digest and principal used for a decision.

The functional rehearsal exercises named collection access, native managed encryption/decryption, key inventory, restart and restoration from a stale native archive. The same workload runs in WSL and a KVM guest. Qualification of distributed policy publication, concurrent withdrawal during an in-flight operation, CLI administration and other providers remains open.

Run `python3 scripts/security/resource_policy_recovery.py /path/to/citadel-api /path/to/citadel results.json` in a disposable Linux namespace or guest. Use `CITADEL_VM_RESOURCE_POLICY=1` with the existing clean-restore VM harness for the guest run.
