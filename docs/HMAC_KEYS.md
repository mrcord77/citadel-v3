# HMAC-SHA256 keys

The native software keystore supports the immutable `Mac` key type and `hmac-sha256` algorithm. Each version contains 32 random secret bytes, wrapped by its parent KEK through the existing Citadel hierarchy. Its public-key field is empty. Existing signing and envelope operations reject MAC keys before unwrapping their secrets. The algorithm catalog and version inventory expose the `mac` purpose.

Create a key through `POST /api/keys` with `key_type` set to `Mac` and a parent KEK. Activate it using the existing lifecycle endpoint. The generation endpoint requires management permission and access to the parent's domain. Explicit record or wrapping suites are rejected for this key type. Rotation retains the key's ID and creates a new independently generated MAC version under the same parent.

## Operations

`POST /api/v2/kms/keys/{id}/mac-sign` requires `mac-sign` scope and accepts `{"payload_hex":"..."}`. It returns the key ID, selected primary version, `hmac-sha256` algorithm and `mac_hex`. The tag covers exactly the decoded message bytes. HMAC uses no nonce. Repeating the same bytes under the same version yields the same 32-byte tag. The maximum message length is 512 KiB.

`POST /api/v2/kms/keys/{id}/mac-verify` requires `mac-verify` scope and accepts `{"payload_hex":"...","key_version":1,"mac_hex":"..."}`. Its response contains the key ID, exact version, algorithm and a `valid` boolean. Verification uses the secret of the named retained version. A changed message, tag or usable version yields `valid:false`. An unavailable or disabled version denies the operation. Candidate tags must have the full 32-byte length. Tag comparison uses the maintained HMAC library's constant-time `verify_slice` operation.

Global administrators can perform both operations. The existing `read`, `sign`, data-encryption and legacy `encrypt` roles do not grant either new MAC permission. The two new scopes grant separate actions. MAC authorization binds the key ID, domain, complete message, sign/verify mode, requested version and candidate tag. The keystore validates this capability again, enforces the key type and current state, and recursively unwraps the native KEK chain.

Both actions require an active or rotated key. Creation of new tags additionally requires the active state. Historical verification works after rotation and service restart while that version and its wrapping chain remain usable. Disabled versions deny both actions. Restoring a disabled version restores authorized verification. Key or parent revocation prevents use. Missing wrapping material returns an availability error and performs no fallback.

Each completed computation, including an invalid verification, increments the persisted key-wide usage counter before returning a result. Configured usage and strict lifetime limits deny both actions when exhausted. Rotation triggers deny creation of new tags while allowing eligible historical verification. An explicitly configured policy that is unavailable denies use. Audit entries identify the version, action, message length and verification outcome while omitting message bytes, tags and secrets.

The profile uses RustCrypto HMAC-SHA256 and the existing software secret wrapping. A FIPS envelope build does not establish a validated HMAC implementation or operating environment. No MAC secret-export or raw-import API is provided by this increment. New stores containing `Mac` keys require an executable that understands this additive key type.

Delayed per-version destruction currently supports the separately qualified native encryption and ML-DSA purposes. Scheduling that operation for a MAC key is rejected. MAC-specific destruction scheduling requires its own retained-backup and stale-recovery qualification before activation.

## Functional evidence

Five native tests cover the wrapped known-answer path, immutable purpose and hierarchy, bound authorization inputs, rotation, disabled versions, parent revocation and persisted usage policy. Two known-answer values come from RFC 4231 cases 1 and 2. The short published keys are zero-extended to this profile's fixed 32-byte size, preserving the padded HMAC block and the published tag. The unmodified expected tags are also checked with Python's independent HMAC implementation. [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231.html)

Build the API with the repository lockfile, then replay the disposable HTTP scenario

```sh
python3 scripts/security/mac_recovery.py /absolute/path/to/citadel-api /absolute/path/to/receipt.json
cargo test --locked -p citadel-keystore --lib keystore::mac -- --test-threads=1
```

The HTTP scenario verifies narrow permissions, wrong-purpose denial, altered messages and tags, concurrent repeated calls, exact historical verification after rotation and restart, disabled-version restoration and revocation. It inspects persisted test metadata to confirm that all generated MAC versions have KEK-wrapped secret material. It also removes a disposable wrapping-parent file, verifies denial, restores it and checks that the original tag is recovered.
