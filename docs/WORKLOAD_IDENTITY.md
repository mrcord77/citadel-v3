# Workload access tokens for native stored records

Build the API with `--features workload-tokens` to accept short-lived signed
access tokens from one configured issuer. Native bearer credentials continue to
work. The verifier uses the pinned jsonwebtoken library and AWS-LC for RS256.
It verifies the token on every request and uses the current Citadel credential
authority to resolve the workload's access. This profile supports native v1
stored-record encrypt and decrypt.

Provision a separate domain-scoped record-read or record-write credential for
each workload. Keep the provisioned bearer secret out of the workload. A mapped
entry must have only record scopes and at least one allowed domain. Configure
the following JSON in the operator-controlled `CITADEL_WORKLOAD_TRUST_JSON`.
Supply the issuer's authenticated public RSA modulus and exponent in JWK
base64url form and use the actual Citadel credential ID. Obtain the signing
key and issuer identity from a trusted operator channel.

```json
{"issuer":"https://issuer.example.test","audience":"citadel:billing-api","kid":"dec",
 "rsa_modulus":"REPLACE_WITH_PUBLIC_MODULUS","rsa_exponent":"AQAB",
 "workloads":[{"sub":"invoice-reader","client_id":"billing-worker","credential_id":"ck_REPLACE"}]}
```

The issuer sends an access token with type `at+jwt`, algorithm `RS256` and the
configured key ID. Citadel validates issuer, audience, issue and expiry times,
any not-before time, subject, client ID and record scope. The access token must
carry a nonempty token ID and have a lifetime of at most five minutes. A token
can be reused during its validity. The service clock must be accurate.
A valid token can exercise only its verified record scope within the current
local credential's permissions. Revoke that credential to withdraw access
immediately through the existing authority. Caller-supplied JWKS addresses,
key material and critical extensions are refused.

For planned rollover, replace the three single-key fields with an operator-pinned
`"jwks":{"keys":[...]}` object. Each public JWK requires `kty=RSA`, `kid`,
`n` and `e=AQAB`. If supplied, `alg` must be `RS256`, `use` must be `sig`,
and `key_ops` must contain only `verify`. Use distinct key IDs and moduli.
Install the old and new public keys and restart every verifier before the issuer
starts using the new signer. After outstanding tokens expire, remove the old
key and restart every verifier. Verify an authorized read on the new key and
a denial on the retired key. The issuer key ID selects the exact verification
key. [RFC 7517, sections 4.5 and 5](https://www.rfc-editor.org/rfc/rfc7517.html#section-4.5)

For emergency withdrawal, revoke the mapped Citadel credentials while replacing
trust on every instance. Remote discovery, automatic key refresh, per-token
revocation and identity-provider availability remain outside this profile.
The local rehearsal generates short-lived test keys and tokens. It does not
contact a hosted identity provider. The record API still requires TLS in
deployment, and credentials, raw tokens and signing keys stay out of logs.

The profile follows the access-token and JWT validation guidance in
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) and
[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html).
