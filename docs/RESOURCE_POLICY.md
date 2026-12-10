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

## Retaining the current policy through restart

The optional `CITADEL_RESOURCE_POLICY_CHECKPOINT` points to a separately retained JSON observation. Its `revision` and `sha256` must match the exact bytes of the active policy. The service validates this match at startup and on policy reads. Keep the checkpoint outside the keystore under an independently controlled path. Its configured path must also avoid traversing the store through directory links. Use operator-controlled directories and grant the service read access, with write access reserved to the operator.

The checkpoint format is `{"revision":2,"sha256":"64 lowercase hex characters"}`. The hash includes all policy whitespace and its final newline. The existing unenrolled profile retains its in-process revision checks. Enrolling the checkpoint adds the retained current observation used after restart. A configured checkpoint requires a configured policy. Missing, malformed or mismatched observations withhold sensitive operations and refuse startup.

Use the Linux publisher with the same qualified API binary used by the service. Its read-only `citadel-api --validate-resource-policy CANDIDATE` mode shares the service's policy parser and returns the exact revision and hash. The publisher verifies the returned hash against its candidate snapshot before updating either authority. This includes the native timestamp syntax and limits.

```sh
python3 scripts/security/publish_resource_policy.py init \
  --api /opt/citadel/citadel-api --candidate /ops/policy-candidate.json \
  --policy /ops/current-policy.json --checkpoint /retained/policy-current.json \
  --data-dir /srv/citadel
```

Set both policy environment variables and restart the service to enroll it. Later publications use `advance`. Each changed policy requires a strictly higher revision. An identical revision and hash supports retrying an interrupted publication. Initialization requires an absent checkpoint. A missing previously enrolled checkpoint requires operator recovery from retained authority.

The publisher serializes cooperating writers with a lock on the checkpoint directory. It synchronizes and atomically replaces the checkpoint first, then synchronizes and atomically replaces the matching policy. It acknowledges only after both directory updates are synchronized. During a partial update the service refuses use until the matching policy is installed. Retry `advance` with the exact same candidate to finish that publication. The optional `--reader-group` on `init` grants the Linux service group read access, and later advances preserve that setting.

Recover the current checkpoint independently when restoring an older policy or native archive. The rehearsal retains a later denial, restores an old archive and old policy, and observes startup refusal. Restoring the matching current policy allows the authorized peer to decrypt the exact original invoice while the withdrawn principal remains denied.

If both the policy and its checkpoint are rolled back to matching old versions, a restarted service reads that old state. This mechanism depends on retaining the current checkpoint through the recovery. Protect its storage and operator identity, and include it with the independent credential, revocation and audit authorities in recovery planning. The local qualification covers Linux single-writer native file storage on one physical host. Distributed publication, simultaneous loss of retained authorities, in-flight withdrawal guarantees and hardware protection require separate qualification.

Run `python3 scripts/security/resource_policy_checkpoint.py API CLI results.json` inside a disposable Linux namespace. Set `CITADEL_VM_RESOURCE_POLICY_CHECKPOINT=1` for the clean-restore guest campaign. The original unenrolled policy rehearsal remains available through `CITADEL_VM_RESOURCE_POLICY=1`.
