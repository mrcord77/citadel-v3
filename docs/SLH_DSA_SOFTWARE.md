# Pure SLH-DSA software signing (G24)

This optional profile signs original messages with SLH-DSA-SHA2-128s (FIPS 205 category 1). It is a hash-based signature family, not an encryption or KEM layer. Existing ML-DSA-65 signing and encryption defaults are unchanged. Build API and CLI with `--features slh-signing`; an ordinary build neither advertises nor creates this profile.

## Contract

Create `slh-dsa-sha2-128s` under a KEK, activate it, then call `POST /api/v2/kms/keys/{id}/sign-message` with only `message_hex`. Inputs are exact original binary messages, 0–65536 decoded bytes. Context is fixed empty. Prehash and caller context are unsupported and rejected as unknown fields. This key type is immutable and cannot use the ML-DSA `/sign`, ECDSA/RSA `/sign-digest`, encryption, MAC or raw AES operations.

Signatures are raw 7856 bytes. Version-specific public export supports raw 32-byte FIPS-205 public keys (default), 50-byte SPKI DER and 122-byte SPKI PEM, OID `2.16.840.1.101.3.4.3.20`. Response checksums cover the exact exported bytes. External clients verify pure SLH-DSA with empty context, not a hash substituted for the message. Rotation creates new independent material while historical enabled public versions remain exportable.

Existing Manage/key-domain creation checks, Sign/key-domain operation checks, Read/domain export checks, one-shot payload-bound capabilities, execution-time TTL checks, native version disable, rotation, revocation, destruction, retirement, encrypted backups and mandatory audit handling apply. A returned signature requires successful mandatory audit and usage persistence. Failure or timeout does not imply that a private computation never began; callers must treat an unreturned result as unknown. No idempotent signing or signature replay prevention is promised.

## Software admission and provider

Generation and signing execute on dedicated threads with 8 MiB stacks, outside Tokio's cooperative workers. At most two jobs per process are admitted, with no internal job queue. A cancelled caller does not release its worker's permit before the computation ends. Saturated signing returns 503 without signature output. These limits are per process, not a cluster-wide resource guarantee. Pure SLH-DSA-128s is deliberately slow; deployment capacity must be measured on intended hardware.

The optional pinned provider is RustCrypto `slh-dsa = 0.2.0`, with its `zeroize` feature. Its documented minimum Rust version is 1.87 (the current API/keystore require 1.89). The provider documentation explicitly says it has never been independently audited and warns that its stack allocation needs care. This feature is an opt-in software profile, not a claim of an audited or FIPS-validated cryptographic module, HSM support, physical custody, timing certification or production capacity approval.

Fallible OS entropy seeds the maintained rand 0.10.2 StdRng to satisfy the provider's infallible RNG interface for generation. A fresh OS-generated 16-byte randomizer is supplied for each signature. Seed buffers, serialized private material and the provider's secret seed/PRF fields are zeroized; complete erasure of every RNG temporary is not claimed. Production performs no OpenSSL subprocess and implements no cryptographic primitive itself. Signatures self-verify before publication and private/public metadata must match.

## Qualification

`citadel-signer/tests/slh_vectors.rs` verifies the pinned official NIST ACVP external/pure SHA2-128s signature-verification cases, including malformed lengths and invalid signatures. These cover provider conformance, not an audit. `slh_roundtrip.rs` checks generation, pure-message signing, altered inputs and boundaries on an explicit 8 MiB stack.

`scripts/security/slh_reference` builds a separate Go verifier using Cloudflare CIRCL v1.6.5. `scripts/security/slh_signing.py` uses it and OpenSSL 3.5+ to verify actual API-generated signatures, exact public encodings, lifecycle, wrong purpose/scope/domain, retained denial and encrypted restore. The optional `CITADEL_VM_SLH=1` clean-restore rehearsal runs the source exercise and then restores an active signing key and retained revocations in a fresh guest without its source disk. Pass `CITADEL_SLH_GO_REFERENCE` to the independent verifier executable. Raw results and failed controls are retained in the evidence package; test completion is not independent security validation.

Prehash SLH-DSA, additional parameter sets, external key import, private export, hardware providers, distributed admission and physical-host disaster recovery are outside this bounded profile.

Sources: [RustCrypto provider documentation](https://docs.rs/slh-dsa/0.2.0/slh_dsa/), [FIPS 205](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf), [CIRCL SLH-DSA](https://pkg.go.dev/github.com/cloudflare/circl/sign/slhdsa).