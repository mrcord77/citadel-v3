# Native metadata retirement

An operator can retire metadata for a destroyed native DataEncrypting, Signing, EcdsaP256, EcdsaP384, EcdsaSecp256k1, Ed25519 or Mac leaf after accounting for its references. The permanent receipt keeps its key ID and domain reserved. Enable API writes on Linux with `CITADEL_ENABLE_METADATA_RETIREMENT=1`. Configure the independent revocation journal and checkpoint before enrollment.

Use GET or POST on `/api/v2/kms/keys/{id}/retention` to inspect or change the declared inventory. Enroll with an inventory ID and an explicit declaration of completeness. Register each record, backup and metadata reference using its ID, versions and SHA-256. A release needs its own evidence hash and the current inventory revision. Operators must account for external copies themselves. Citadel can enforce the references they register.

Use GET on `/api/v2/kms/keys/{id}/retirement` to inspect state and the primary revision. After authorized key destruction, POST the operation ID, expected primary revision and inventory revision to that path. An active hold or named binding blocks retirement. Retry an accepted operation with the same parameters to recover its original receipt. The offline commands are `citadel key retention --help` and `citadel key retire --help`. Offline mutation requires exclusive store access.

The local functional test uses temporary keys. It checks refusal to destroy a held key, the receipt after restart, and the public view returned by both API and CLI after substituting a stale active key file or removing that file. This qualifies the tested native file profile on Linux. Provider custody and distributed catalog retirement require separate qualification.

The ECDSA rehearsal can select each software curve explicitly. Run `python3 scripts/security/metadata_retirement_live.py <api> <cli> p256.json EcdsaP256` and repeat with `EcdsaP384`. Each selected curve signs an invoice that OpenSSL verifies before withdrawal. Signing is denied after revocation, destruction, and stale or missing metadata recovery, while the original retirement receipt is retained. Native delayed-destruction tests use injected clocks and separately verify both signing purposes.

Native RSA3072/OAEP-SHA256 is an accepted leaf purpose for metadata retirement after destruction and retention clearance. [RSA profile](RSA_OAEP.md)
