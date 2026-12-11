# Software RSA-OAEP external-sender decryption

Citadel supports one native software asymmetric-decrypt profile: `rsa-decrypt-oaep-3072-sha256`. It uses RSA3072 with exponent 65537, OAEP SHA256, MGF1-SHA256, and an empty label. Maximum plaintext 318 bytes; ciphertext exactly 384 bytes. This is classical interoperability, not a post-quantum protection claim. Use the existing hybrid envelope for post-quantum data protection.

Create `RsaOaep3072Sha256` (or algorithm ID) beneath an active KEK and activate it. Export its version-specific public key from `GET /api/v2/kms/keys/{id}/versions/{version}/public-key?format=spki-pem` with `read` scope. DER is the default; raw is unsupported. The external sender uses that public key to encrypt independently. Send `{ "key_version": 1, "ciphertext_hex": "..." }` to `POST /api/v2/kms/keys/{id}/asymmetric-decrypt` with the explicit `asymmetric-decrypt` scope. Success returns `{ "plaintext_hex": "..." }`. The legacy `encrypt` compatibility scope does not grant this new capability. Domain restrictions apply. Conditional credentials are rejected on this endpoint until separately qualified.

Each key has an immutable asymmetric-decrypt purpose. Signing, MAC, AES and envelope keys cannot be used here. Version selection is explicit, so rotation preserves decryption with enabled historical versions; it does not rewrite external ciphertexts. Exported public-key metadata must match the unwrapped private key. Disabled, destroyed, revoked, expired or policy-exhausted keys deny decryption. Scheduled destruction, retained denial after stale restore, and metadata retirement use the same native lifecycle controls as other leaves.

The authorization capability binds key ID, version and exact ciphertext and is consumed once. Freshness is checked under the key mutex and again after custody access, before the private operation. Required audit append precedes result delivery; append failure withholds plaintext. Successful private operations increment usage even if later result delivery is withheld. Rejected padding does not increment successful-use quota. Production authentication and audit failures can return 401/403/503. Requests reaching the operation return the same 400 opaque body for validation/decrypt failures and run the shared response-floor/dummy-work policy. This is not a claim of equal execution time or independent side-channel validation.

The pinned `aws-lc-rs =1.17.1` provider uses its public RSA-OAEP API with the fixed SHA256/MGF1SHA256 algorithm and empty label. Private PKCS8 and plaintext buffers owned by Citadel use zeroizing storage. Key generation runs in a bounded blocking pool (two concurrent jobs); decrypt concurrency is separately limited to two. Native private operations still consume application worker time; capacity must be measured for the deployment. This is the default non-FIPS AWS-LC software profile, not an HSM or FIPS certification claim. Enabling another build profile requires separate qualification.

An initial `rsa =0.10.0` candidate failed pinned upstream Wycheproof 3072/SHA256 conformance (tcId 23, invalid OAEP padding) and was excluded. The original failure is retained in the local evidence. The provider was replaced through its maintained public API; Citadel adds no custom RSA padding implementation. This bounded conformance result does not demonstrate key exposure.

Qualification commands:

```sh
cargo test --locked --offline -p citadel-keystore rsa_oaep
cargo test --locked --offline -p citadel-keystore rsa_
python3 scripts/security/rsa_oaep.py /path/citadel-api /path/citadel /path/new-result.json
CITADEL_VM_RSA_OAEP=1 bash scripts/security/clean_restore_vm.sh BASE_INPUTS API CLI NEW_RESULTS
```

The committed Wycheproof public test vectors are pinned to their upstream commit in `citadel-keystore/tests/fixtures/RSA_OAEP_PROVENANCE.txt`. The profile rejects non-empty labels, including otherwise-valid vectors for another label. The live harness uses an independent OpenSSL sender, inspects 3072-bit modulus/exponent, recovers empty/binary/maximum messages, tests wrong digest/MGF/label and scope/domain failures, rotation and historical keys, encrypted restore, a new external message after restore, and stale restore after credential/key revocation. Failed runs remain in the local evidence record.

G17 remains partial for the full Google parity inventory: RSA2048/4096, other advertised digest combinations, hardware/external profiles, a qualified FIPS deployment, production capacity and independent validation are not implemented or qualified by this profile.

Build graph: the qualified default links `aws-lc-rs 1.17.1` to `aws-lc-sys 0.42.0`. Cargo's existing API `fips` feature unifies the same wrapper's `fips` feature and selects `aws-lc-fips-sys 0.13.11` instead. Both graph descriptions are retained in the local receipt; compilation compatibility does not extend this profile's functionality or certification claim to that backend.

The VM option also exports an independent RSA recovery package to a retained disk. A second boot receives that disk without the source disk. It verifies package checksums and saved public-key fingerprints, recovers both historical messages, decrypts fresh externally encrypted messages using the exported keys, refuses the withdrawn credential and key, and repeats after service restart. Test credentials in the disposable recovery package are not production material.


The FIPS-feature build also passed the same published-vector primitive test and four authorization/audit checks. That is functional backend compatibility only. It does not establish an approved operating environment, key-generation certification, module policy compliance or a certified Citadel deployment. The first explicit `non-fips` feature choice failed composition with `fips`; the final dependency uses the backend dependency feature `aws-lc-sys` so the existing selector can compose. The failed build remains in the evidence.
