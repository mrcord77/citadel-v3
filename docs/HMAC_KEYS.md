# HMAC SHA-2 keys

The native software keystore supports the immutable `Mac` purpose with HMAC-SHA224, HMAC-SHA256, HMAC-SHA384 and HMAC-SHA512. Each version contains random secret bytes, wrapped by its parent KEK through the existing Citadel hierarchy. Its public-key field is empty. Existing signing and envelope operations reject MAC keys before unwrapping their secrets. The algorithm catalog and version inventory expose the selected algorithm and `mac` purpose.

| Algorithm ID | Key bytes | Full tag bytes |
| --- | --- | --- |
| hmac-sha224 | 28 | 28 |
| hmac-sha256 | 32 | 32 |
| hmac-sha384 | 48 | 48 |
| hmac-sha512 | 64 | 64 |

Create a key through `POST /api/keys` with `key_type` set to `Mac`, `algorithm` set to an ID in the table and a parent KEK. Omitting `algorithm` selects HMAC-SHA256. Activate it using the existing lifecycle endpoint. The generation endpoint requires management permission and access to the parent's domain. Explicit record or wrapping suites are rejected for this key type. Setting a MAC algorithm on another purpose is rejected. Rotation retains the key's ID and creates a new independently generated version with the same algorithm under the same parent.

The choice is immutable for this native profile. Use a separate key for a different algorithm. Every retained version records its selection. Older MAC metadata with no selection retains its original HMAC-SHA256 meaning. Inconsistent algorithm histories and incorrect secret lengths deny use and rotation. Existing envelope and ML-DSA formats retain their original dispatch.

## Operations

`POST /api/v2/kms/keys/{id}/mac-sign` requires `mac-sign` scope and accepts `{"payload_hex":"..."}`. It returns the key ID, selected primary version, algorithm and `mac_hex`. The tag covers exactly the decoded message bytes. HMAC uses no nonce. Repeating the same bytes under the same version yields the same full-length tag. The maximum message length is 512 KiB.

`POST /api/v2/kms/keys/{id}/mac-verify` requires `mac-verify` scope and accepts `{"payload_hex":"...","key_version":1,"mac_hex":"..."}`. Its response contains the key ID, exact version, algorithm and a `valid` boolean. Verification uses the secret of the named retained version. A changed message, tag or usable version yields `valid:false`. An unavailable or disabled version denies the operation. Candidate tags must use one supported full length. A length belonging to a different algorithm yields `valid:false`. Truncated tags cannot verify. Tag comparison uses the maintained HMAC library's constant-time `verify_slice` operation for equal-length values.

Global administrators can perform both operations. The existing `read`, `sign`, data-encryption and legacy `encrypt` roles do not grant either new MAC permission. The two new scopes grant separate actions. MAC authorization binds the key ID, domain, complete message, sign/verify mode, requested version and candidate tag. The keystore validates this capability again, enforces the key type and current state, and recursively unwraps the native KEK chain.

Both actions require an active or rotated key. Creation of new tags additionally requires the active state. Historical verification works after rotation and service restart while that version and its wrapping chain remain usable. Disabled versions deny both actions. Restoring a disabled version restores authorized verification. Key or parent revocation prevents use. Missing wrapping material returns an availability error and performs no fallback.

Each completed computation, including an invalid verification, increments the persisted key-wide usage counter before returning a result. Configured usage and strict lifetime limits deny both actions when exhausted. Rotation triggers deny creation of new tags while allowing eligible historical verification. An explicitly configured policy that is unavailable denies use. Audit entries identify the version, action, message length and verification outcome while omitting message bytes, tags and secrets.

The profile uses RustCrypto HMAC and SHA-2 with the existing software secret wrapping. A FIPS envelope build does not establish a validated HMAC implementation or operating environment. New stores containing `Mac` keys require an executable that understands the purpose and selected algorithm. The operator CLI's existing `--key-type mac` creation defaults to SHA256; the HTTP and native library interfaces select every algorithm in the table.

This increment covers the SHA-2 MAC algorithms in the reference matrix. SHA1, truncated output, arbitrary-length imported MAC secrets, external HSM MAC execution and MAC-specific import protocols remain outside this profile. Google also offers SHA1 as a legacy compatibility algorithm. HMAC-SHA256 remains the default here. [Google algorithm matrix](https://docs.cloud.google.com/kms/docs/algorithms#mac_signing_algorithms)

Delayed per-version destruction currently supports the separately qualified native encryption and ML-DSA purposes. Scheduling that operation for a MAC key is rejected. MAC-specific destruction scheduling requires its own retained-backup and stale-recovery qualification before activation.

## Functional evidence

Seven native tests cover the wrapped known-answer path, immutable purpose and algorithms, legacy metadata, hierarchy, bound authorization inputs, rotation, disabled versions, parent revocation and persisted usage policy. Eight known-answer values come from RFC 4231 cases 1 and 2 across all four SHA-2 algorithms. The short published keys are zero-extended to the profile's corresponding key size, preserving the padded HMAC block and published tags. The unmodified expected tags are also checked with Python's independent HMAC implementation. [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231.html)

Build the API with the repository lockfile, then replay the disposable HTTP scenario

```sh
python3 scripts/security/mac_recovery.py /absolute/path/to/citadel-api /absolute/path/to/receipt.json
cargo test --locked -p citadel-keystore --lib keystore::mac -- --test-threads=1
```

The HTTP scenario repeats narrow permissions, wrong-purpose denial, altered messages and tags, concurrent calls, historical verification after rotation and restart, disabled-version restoration and revocation for each algorithm. It inspects persisted metadata to confirm that all generated MAC versions have KEK-wrapped secret material and preserve the selected algorithm. It also removes a disposable wrapping-parent file, verifies denial, restores it and checks that the original tag is recovered.

The native operation rechecks capability TTL and any attached validity window after waiting for key ownership and custody, before starting cryptographic work. Expired queued requests withhold results. [Execution authorization](EXECUTION_AUTHORIZATION.md)
