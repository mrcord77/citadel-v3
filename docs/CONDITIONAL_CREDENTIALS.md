# Conditional operation credentials

Create a domain-scoped credential with qualified record or raw GCM scopes and an optional immutable `validity` object. Record operations accept `record-read` and `record-write`. Raw GCM operations accept `data-encrypt` and `data-decrypt`. Its `not_before` and `expires_at` members are RFC 3339 timestamps. Either can be omitted. The opening instant is inclusive and expiry is exclusive. Both timestamps together must form a nonempty interval. New credentials with an elapsed expiry are refused. An empty or absent object retains the existing unbounded behavior.

For example, an administrator can submit the following to `POST /api/auth/keys`.

```json
{
  "name": "invoice-reader-window",
  "scopes": ["record-read"],
  "allowed_domains": ["0123456789abcdef0123456789abcdef"],
  "validity": {
    "not_before": "2027-01-01T09:00:00Z",
    "expires_at": "2027-01-01T17:00:00Z"
  }
}
```

The plaintext API key is returned once. The administrator's key list includes the persisted validity for conditional credentials. Existing unbounded entries keep their previous output shape. The `active` field reports the credential enabled flag. The validity window independently determines whether it can currently operate. Conditions are accepted for credentials containing these qualified scopes with at least one domain. Record scopes qualify native v1 record encrypt, decrypt and migrate. Data scopes qualify the raw GCM encrypt and decrypt routes. Other authenticated routes, including optional provider v2 operations, are refused for this credential profile. Provider execution deadlines need separate qualification. Admin, manage, read, sign and legacy encryption scope bundles require their existing credential profile. To change a conditional policy, issue a new credential and revoke the previous one.

Conditional credential creation requires current independently retained `CITADEL_REVOCATION_DIR` and `CITADEL_CHECKPOINT_DIR`. Before publishing the credential table, Citadel retains an immutable digest of its identity, credential hash, domains, scopes and validity. A retry can retain the same digest. An attempt to replace it with a different digest is refused. Names, last-use timestamps and permanent revocation remain independently mutable. An interrupted creation can leave an unused policy digest for an identity whose credential table entry was never published. That identity provides no access.

Every new request checks current credential and revocation state plus its time window. Restricted identities are rechecked against current credential and revocation authority after request-body collection. A held request cannot use a credential revoked during its wait, and an unavailable authority refuses it. The window is carried through domain authorization and the native authorization capability. The keystore verifies the narrowed absolute window when admitting the cryptographic operation. A request that starts before expiry but holds its body until after expiry is refused. Work accepted at the cryptographic boundary before expiry may finish after that instant. Millisecond capability bounds conservatively round fractional starts upward and expiries downward by less than one millisecond.

Pinned issuer workload tokens inherit their binding credential's time condition. The request's expiry is capped at the earlier of the verified signed token expiry and stored credential expiry. This cap lives in the in-memory request and native capability. It does not update the credential table or retain individual token expiries. A token cannot keep a credential usable after its window closes, and an active credential cannot extend an expired token.

A conditional entry without its retained digest is denied. A known conditional identity whose window was stripped or whose hash, scopes or domains were changed also remains denied. This protects current readers when an older writer drops the new field or a modified credential table is restored. Permanent credential revocation takes precedence even when a valid old policy is restored. Revocation/credential/checkpoint outages refuse access. Keep the independently retained checkpoint current during recovery. Restoring every authority to older state together loses those later decisions.

Empty conditional-policy maps are omitted from the authority format, preserving legacy serialization until a conditional identity is retained. Once the new map exists, use upgraded software for every reader and writer. Older strict checkpoint readers refuse that format. Operators must keep the process lifetime writer leases, independent authorities and synchronized host clocks in place. Host-clock rollback is outside this single-host time-policy guarantee.

Run the following from the repository.

```sh
cargo test --locked -p citadel-core external_time_window
cargo test --locked -p citadel-keystore --lib conditional_credential
cargo test --locked -p citadel-api --features workload-tokens
cargo build --locked -p citadel-api -p citadel-cli --features citadel-api/workload-tokens
python3 scripts/security/credential_validity.py target/debug/citadel-api target/debug/citadel --workloads --output credential-validity.json
```

The live test uses real wall-clock deadlines and deliberately holds HTTP request bodies across expiry. It checks exact invoice recovery, future activation, credential expiry, both orders of token versus credential expiry, restart, external authority outages, stripped policy and permanent revocation across a stale credential restore. Its issuer keys and records are disposable fixtures.

The native operation rechecks capability TTL and any attached validity window after waiting for key ownership and custody, before starting cryptographic work. Expired queued requests withhold results. [Execution authorization](EXECUTION_AUTHORIZATION.md)

Domain-scoped conditional data-encrypt and data-decrypt credentials can use the raw GCM endpoints. The raw capability carries the credential window and rechecks it after lock/custody waits immediately before AES-GCM. The handler rechecks conditional credential state after collecting the body. [Raw GCM operations](RAW_GCM.md)
