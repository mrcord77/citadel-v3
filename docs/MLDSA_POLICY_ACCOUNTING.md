# ML-DSA signing policy and usage accounting

Native ML-DSA signing now checks the selected key policy before unwrapping the signing seed. The policy must be registered and include the key's immutable purpose in `applies_to`. A due rotation trigger, exhausted usage budget or enforced cryptoperiod expiry withholds the signature. The existing classical signing paths use the same policy gate.

Each completed signing computation with current authorization increments `usage_count` under the key's mutation lock. The service persists the new count before its required audit append and result delivery. Raw ML-DSA signatures and Citadel Native Assertions consume the same key budget. Public verification leaves that count unchanged. Rotation preserves the key-wide count, and process restart reads the persisted value.

Malformed requests, unavailable credentials, policy denial and disabled versions leave the count unchanged. If the count is committed and the required audit append then fails, the response is withheld and the charge remains. This conservative accounting prevents an audit retry from releasing an uncharged signature. The service's existing audit recovery behavior still applies.

## Configuring a limited signing key

An embedding application can register a `KeyPolicy` through the existing `Keystore::register_policy` interface. Include `KeyType::Signing` in `applies_to`, set `max_usage_count`, and select that registered ID with the existing `policy_id` field when generating the signing key. Supply the policy definition again during service initialization after restart. A missing definition fails closed for signing.

The standalone API and CLI now support operator-owned startup definitions through `CITADEL_SIGNING_POLICY_FILE` and the no-clobber `citadel init-signing-policy` command. See [Operator signing policies](OPERATOR_SIGNING_POLICIES.md) for deployment, bounds and recovery. The original contract tests still inject a typed custom policy into the ordinary public router. No remote policy-management endpoint is added.

An unassigned policy selects the existing unbounded policy mode. Signing still persists its operation count. Explicit policies assigned to existing signing keys must include the corresponding key type. The ML-DSA-65 signature algorithm, message semantics, result shape and CNA wire constants are preserved.

## Qualification scope

The initial four public-router contract checks failed on the previous core and passed after repair. The final matching contract set includes seven checks and real fresh-process restart phases. The same authorized concurrency case submitted eight requests against a three-signature limit. The repaired router returned exactly three signatures, and the persisted count was three. Tests also cover missing/inapplicable policies, shared raw/CNA accounting, malformed and unauthorized requests, disabled versions, rotation, historical verification, restart, policy expiry, due rotation and failed required audit.

With the file backend enrolled in the independently retained journal and checkpoint, each native signing path charges a bounded key against the checkpoint before releasing its signature. Restoring older key rows or restarting with a higher or absent limit cannot replenish an enrolled budget. ML-DSA, ECDSA, RSA, Ed25519 and the opt-in SLH-DSA path use the key-wide signing counter. AES uses a separate counter. A storage or audit failure after a charge can consume it. Preserve the current independent authority during recovery. Use a compatible reader after the first signing charge writes the new checkpoint field. Deployments without the independent file authority retain metadata-only accounting and can roll counts back with their backups. The present qualification covers the native software single-writer profile and process restart, with custom policy registration through the library/router initialization path.
