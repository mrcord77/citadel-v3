# Operator signing policies

The native software API and CLI can load an operator-owned signing-policy bundle at startup. This closes the previous need to inject custom limits through an embedding application. It does not add a remote policy editing endpoint or change unassigned keys.

On the supported Linux deployment, create the file in a trusted directory on a filesystem that enforces Unix permissions:

```sh
citadel init-signing-policy /etc/citadel/signing.json \
  --id signing-invoices --key-type Ed25519 --max-signatures 1000000 \
  --max-age-seconds 7776000
export CITADEL_SIGNING_POLICY_FILE=/etc/citadel/signing.json
```

The initializer validates the entire policy, creates a new file with mode `0600` and syncs it. An existing path is never overwritten. If creation fails, inspect/remove any partial file before retrying. It requires no master key and opens no keystore. Run it as the service identity or arrange ownership/read access separately. Keep the file and its directory under trusted operator control; the reader does not authenticate operator identity or protect a writable parent directory. Windows-mounted filesystems that report group/world writable mode need an appropriate Linux deployment/config filesystem; silently ignoring the permission check is not supported.

Select `"policy_id":"signing-invoices"` in the existing `POST /api/keys` request or `citadel key generate --policy signing-invoices` invocation. Ordinary Manage/domain/parent permissions still apply. `--key-type` uses the exact JSON `KeyType` spelling. Supported signing types are Signing (ML-DSA-65), MlDsa87, EcdsaP256, EcdsaP384, EcdsaSecp256k1, Ed25519, RsaPss3072Sha256, RsaPkcs13072Sha256 and SlhDsaSha2128s. A policy declaration does not enable a disabled algorithm feature.

The JSON file has the following operator schema (unrecognized fields fail):

```json
{"version":1,"policies":[{"id":"signing-invoices","name":"Invoice signing","applies_to":["Ed25519"],"max_signatures":1000000,"max_age_seconds":7776000}]}
```

`max_age_seconds` may be null/omitted. Otherwise it is 1..315576000 seconds from the key's activation timestamp, following existing cryptoperiod semantics. The maximum signature count must be positive and is key-wide across versions, not a daily rate. Rotation does not replenish the count. Policies do not trigger automatic rotation. Public verification does not consume the signing budget. The checked types must match the immutable key purpose; a mismatched or missing definition withholds signatures.

Files are capped at 64 KiB, 1..64 policies; IDs are unique lowercase/digit/hyphen slugs prefixed `signing-` with at most 96 bytes. Names are 1..256 bytes with no control characters. The descriptor-first reader refuses a final symlink, FIFO, directory, oversized file or group/world writable file on Unix. Invalid/missing configured files abort initialization. No configuration environment variable preserves existing behavior, but previously assigned custom-policy keys still fail closed when their definitions are absent.

Definitions are startup snapshots, not hot reloads. Deploy the same definitions to all writers and retain them separately from encrypted key backups; metadata retains only policy IDs. Treat policy edits, deliberate removal/reassignment and clock administration as privileged operations. The operator can deliberately loosen a limit; this feature is not a tamper-resistant policy authority. The API and CLI use the same loader. Embedded callers can continue to use the existing typed registration interface.

## Qualification and boundaries

`scripts/security/signing_policy_operator.py` creates the policy through the actual CLI and exercises live API signing with budgets of two on Ed25519, ML-DSA-65 and P-256, reader/foreign-tenant/revoked-credential denial without charging, revoked-key denial, wrong-purpose policy, expiry, restart and current encrypted snapshot restore. OpenSSL verifies an emitted Ed25519 signature and rejects a changed message. Missing configuration, malformed JSON, FIFO and symlink cases fail closed, then recovery with the original file preserves the exhausted limit. The optional `CITADEL_VM_SIGNING_OPERATOR=1` clean-restore harness runs these cases inside a Linux guest and retains its receipt with a serial SHA256 check.

This feature supplies policy definitions, not independent usage rollback protection. A stale key backup can roll back the preexisting metadata counter unless the separately qualified retained signing floor is enabled. This packet tests current snapshot restore and restart, not that later integration. It qualifies three profiles functionally, not every supported algorithm, hardware custody, physical-host failure, policy consensus or a public cloud IAM contract. Native signing authorization, fail-closed audit and signing-stage logic are unchanged.

## Retained-floor integration rehearsal

scripts/security/signing_policy_restore.py is the separate integration test for the generic independently retained signing reservation. It covers all eight default native signing algorithms and optionally a ninth SLH-DSA profile with --include-slh. It creates a real encrypted archive at zero uses, consumes each two-signature limit, restarts and verifies exhaustion, raises the operator definitions to 99, restores the old archive into a fresh directory with the original retained journal/checkpoint kept outside the archive, confirms that metadata actually returned to zero, and requires signing to remain denied through another restart. This test must fail on a metadata-only baseline. On revision 083a56d, Linux CI exercised 126 HTTP operations across eight signing profiles. All eight restored zero-use keys refused signing after the policy limit increased to 99, including after a second restart. The separate operator test passed 89 HTTP operations and five initialization controls. [CI run](https://github.com/mrcord77/citadel-v3/actions/runs/48730811205) It does not exercise Native Assertion issuance separately.
