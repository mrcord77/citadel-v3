# What Citadel protects

Citadel is a self-hosted key management service for applications that store encrypted records. An accounts-payable system, for example, can put an encrypted invoice in its database and ask Citadel to open it for a clerk. The application decides which invoice the clerk may request. Citadel checks the credential, domain, key state and cryptographic binding of that record before returning plaintext.

## Who holds what?

| Holder | Responsibility |
| --- | --- |
| Application | Store the encrypted blob, record ID, associated data and context together. Enforce row-level access and choose the current revision. |
| Citadel | Manage key versions and policies. Protect child keys in the hierarchy from Root to Domain to project key to data key. Protect logical Root and Domain material through the configured file or device custody profile. |
| Provider operators, when configured | Protect each enrolled provider's key, disable state and witness. In the experimental dual-provider profile, the X-Wing and HQC services both participate. Signed release grants can bind access to a specific request and ciphertext. |
| Recovery operator | Restore the key hierarchy, application records and required provider state. Keep current credential and revocation authorities independently of older application backups. |

## Choose a profile

Default stored records use hybrid classical and post-quantum encryption. A3 uses X25519 and ML-KEM-768; A4 uses P-384 and ML-KEM-1024. The default Docker image supports Redis-backed replay protection. Linux builds can separately enable X-Wing provider-backed records. The experimental HQC build adds a second required provider for selected records or a selected project wrapping key. Existing records under a converted project then depend on both providers, including for reads after a restart. [Upgrade register](citadel-kem/UPGRADE_STATUS.md)

Ordinary record reads can be repeated by an authorized reader. A single-use message has different replay rules. Revoking a credential blocks future authorized access through that credential. Archived application data must still be restored against current revocation state. [Integration guide](INTEGRATION_GUIDE.md), [Custody and recovery](citadel-keystore/ROOT_CUSTODY_SCOPE.md)

The Linux file-root deployment supports offline external-master rotation with recovery after interrupted publication. New Linux stores can use a PKCS#11 device for upper-hierarchy wrapping and credential verification. The local device rehearsal used SoftHSM2. Replicas that share a credential authority still require separately managed key stores and a current checkpoint. [Offline rotation](citadel-keystore/OFFLINE_MASTER_ROTATION.md), [device custody](docs/DEVICE_ROOT_PROVIDER.md), [replica authority](docs/DISTRIBUTED_CREDENTIAL_AUTHORITY.md)

## What has been demonstrated?

A clerk recovered the original invoice after key migration and complete service recovery. The revoked contractor stayed denied. During separate outages the operator identified which provider was unavailable. After recovering the signing keys, the operators issued new grants and reopened the same invoice. Docker, systemd and Kubernetes tests exercised restart and retained-state behavior in their own profiles. These were local rehearsals. Physical-site recovery, deployment capacity and the private-byte timing question remain open. [December 9 upgrade and qualification record](docs/releases/2026-12-09.md), [Security maturity](SECURITY_MATURITY.md)
