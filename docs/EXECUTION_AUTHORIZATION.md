# Authorization freshness at execution

Native authorized operations authenticate and consume their one-shot capability
on entry. They recheck its TTL and any external validity window after acquiring
the target key's mutation lock. A request that expires while waiting is refused
before cryptographic work or usage reservation. A later custody lookup can also
wait, so operations recheck freshness after awaited custody access and before
the primitive executes.

This applies to classical digest/message signing, ML-DSA signing, MAC creation
and verification, managed AES encryption/decryption, and native envelope
encryption/decryption. Existing lifecycle, domain, key-version, policy, custody
and audit requirements continue to apply at their operation boundaries.

`AuthorizedContext::validate` remains the consuming authenticity check.
`check_freshness` rechecks time and the bound enforcer generation. Initial token
validation is also required. Calling the freshness check twice does not consume
a capability twice or permit the original capability to be reused.

An expired queued operation changes neither its key usage counter nor its
successful-operation audit record, and returns no cryptographic result. If
envelope decryption already reserved a replay claim before a custody wait,
expiry releases that exact owned claim. A fresh authorization can still decrypt
the same ciphertext. Failure to release because the replay authority is
unavailable retains the conservative denial until recovery or expiry.

The checks govern starting the primitive after waits. A synchronous primitive
already running completes normally. An operation's caller deadline and
response-audit requirement remain separate boundaries.

Run `cargo test --locked -p citadel-keystore --lib execution_authorization_tests`
for ten real-mutex queue controls. Each starts with a valid capability, waits
behind the held key lock until after its window closes, and checks denial,
unchanged usage/audit, fresh successful use and one-shot reuse rejection. Core
tests additionally check TTL/skew and external-window boundaries using fixed
clock values. These are functional authorization checks.

Two additional custody tests gate asynchronous recovery of the existing wrapped KEK. They cover nine secret operations, including recovery of the same replay-protected ciphertext with a fresh capability after the expired attempt releases its owned claim. The transport fixture isolates waiting while preserving the inner encrypted KEK. Provider assurance is qualified separately.
