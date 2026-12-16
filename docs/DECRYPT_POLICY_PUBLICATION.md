# Native decrypt publication policy

Native envelope decrypt and stored-record decrypt retain the policy snapshot observed before authorization. After decryption succeeds, the handler checks current credential and domain authorization again and reloads the policy. A revision or digest change, missing policy, or denied authorization suppresses the plaintext response using the existing opaque error format.

The final snapshot is read after the last authorization await. This defines the last policy decision before response construction. Operators must publish a higher revision and matching independently retained checkpoint. The fence also rejects a newer permissive policy, so a caller may need a new request after a policy update. A retry remains subject to the existing replay protections.

This covers the native envelope and stored-record handlers. Managed AES, raw GCM, RSA, and KEM handlers retain their existing behavior. It does not establish cancellation of bytes already sent to a caller or globally serialized revocation across separate authorities.

The regression checks revision changes, digest changes, policy appearance and disappearance, and stable-policy acceptance. Independent policy stores and asynchronous propagation require separate qualification.

The final check precedes JSON construction, the existing response delay and transport. A withdrawal after this decision cannot retract the result. The file-backed response test checks the exact plaintext on success and its absence on changed revision, withdrawn access or missing policy. It does not inject a live request race.

## Live HTTP rehearsal

Run `python3 scripts/security/publication_rehearsal.py TEST_EXECUTABLE NEW_RECEIPT` with the Linux citadel_api test executable printed by `cargo test --locked -p citadel-api --no-run`. The test-only worker invokes the API main function. A test-only barrier pauses successful record reads after decryption and before the final check. No pause code is compiled into the normal executable.

On December 15 both loopback services reached this barrier using separate copies of the same fixture store. The coordinator replaced their shared policy file with a withdrawal, then released the two reads. Both callers received opaque 400 responses without plaintext. A retry remained denied. Both services recovered the exact invoice after a new revision restored access. The same rehearsal covers a missing file, revision-only change, unchanged policy and restart. This test shares one policy file on one host and does not simulate independent-site propagation.
