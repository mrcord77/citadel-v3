# Citadel Native Assertion signing versions

A CNA includes its signing key ID and version in its signed canonical input. Issuance now supplies that expected version to the authorized keystore signing operation. The keystore checks it under the mutation lock shared with rotation. If rotation won the race, issuance returns a denial without a signature or signing charge; reconstructing and retrying the request selects the new version. Existing raw signing entry points retain their behavior.

Online CNA verification uses the assertion's declared public key version. An eligible historical version continues to verify after rotation. The requested key ID must match the signed key ID and select an ML-DSA-65 Signing key. Revoked, expired or destroyed key state, and disabled or destroyed versions, deny online verification. These service decisions do not change offline verification using an already exported public key.

This change preserves CNA version, suite, canonical serialization, expiry checks and the ML-DSA-65 provider. It does not reinterpret an assertion as a different algorithm. Qualification exercises exact invoice claims before and after rotation/restart, version withdrawal and key revocation, and concurrent authorized assertion issuance with rotation. Concurrent callers may need to retry if the signing version changes before execution.
