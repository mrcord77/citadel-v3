# Linux release candidate verification

This procedure packages the default Rust API and CLI, the offline rekey helper,
the hash-apikey provisioning utility, the device-root helper script, and the default Go software provider. The optional device profile requires the documented system Python PKCS#11 binding and a provisioned module/token on the deployment host. The candidate includes the exact committed
source archive, lockfiles inside that archive, build commands and tool versions,
resolved dependency inventories, and an SPDX 2.3 package inventory. The Cargo
inventory includes optional and development dependencies. The accompanying Cargo
tree records the default normal/build graph and the Go build information records
modules in the service executable.

The signed manifest covers every delivered file, including the provenance and
SBOM. Verification checks the complete file inventory, SHA-256 hashes, signature,
and an independently supplied expected source commit. Supply the trusted public
key through a separate trusted channel. A public key received only inside a
candidate would let a substituted candidate choose its own signer.

Run on Linux with Python 3.10 or later, OpenSSL with Ed25519 support, Git, Cargo,
Rust, and the Go toolchain required by `citadel-kem/go.mod`. Commit the intended
candidate inputs first. Choose new output directories outside the checkout and
place target and evidence directories on the intended evidence disk.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out /secure/operator-release.pem
openssl pkey -in /secure/operator-release.pem -pubout -out /trusted/operator-release.pub
python3 scripts/release/candidate.py build \
  --repo "$PWD" --target /evidence/build-target \
  --output /evidence/candidate --signing-key /secure/operator-release.pem
python3 scripts/release/candidate.py verify \
  --candidate /evidence/candidate \
  --public-key /trusted/operator-release.pub \
  --source-commit COMMIT_FROM_REVIEWED_RELEASE_RECORD
python3 scripts/release/rehearse.py \
  --candidate /evidence/candidate \
  --public-key /trusted/operator-release.pub \
  --source-commit COMMIT_FROM_REVIEWED_RELEASE_RECORD \
  --results /evidence/verification-results
```

For a rehearsal, generate a disposable signing key and record its public-key
fingerprint as a test key. An operational release requires the operator's release
key and its established distribution and revocation process. Keep the private key
outside the candidate and evidence archive.

Copy the candidate, trusted public key and independently recorded source commit
to a clean VM. Use a verifier obtained from the reviewed source. Run verification
before executing candidate tools. The rehearsal executes the CLI and rekey
helper, rejects an altered binary, altered provenance, altered manifest, added
file, wrong signing key and wrong expected source revision. Retain its logs.

The provenance is an operator-signed local build record. It identifies the source
and build inputs supplied by that operator. A hosted builder attestation,
reproducible binary comparison, physical signing device and independent audit
require their corresponding qualification.

### Release signer revocation

For installations that enforce release signer revocation, configure the verifier to
always pass `--signer-policy /trusted/release-revocations.json`. Install this file
through the same independently protected operator channel used for trust keys.
A valid policy has this shape (set the expiry to your actual update deadline).

```json
{"schema":"citadel-release-revocations-v1","expires_utc":"2027-01-01T00:00:00Z","revoked_spki_sha256":[]}
```

To revoke a signer, add the lowercase SHA-256 of its DER SubjectPublicKeyInfo to
the list. Produce that fingerprint with
`openssl pkey -pubin -in signer.pub -pubout -outform DER | sha256sum`.
A current policy containing this fingerprint refuses even previously signed
intact packages. Rotate the trusted key and distribute an updated policy to
each verifier. Missing, malformed and expired configured policies fail closed.
Verification without a configured policy records `signer_revocation: unchecked`.
The policy relies on an accurate local clock and the operator's protected
distribution channel. Offline verifiers can use an older unexpired policy
until it expires; this file alone provides no monotonic rollback protection.
