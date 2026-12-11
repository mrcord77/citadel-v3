# OpenBao Transit external software root custody

This opt-in Linux profile performs root wrapping/unwrapping and credential HMAC operations through an authenticated OpenBao Transit service. The wrapping and HMAC keys stay in that service. The existing operation-based custody boundary, enrollment marker and provider-backed metadata are reused. Default file/environment custody and the existing PKCS11 device-root profile remain separate.

**Protection is external software, not hardware.** The qualified lab uses OpenBao 2.7.3, TLS and separate application/provider service UIDs, with separate persistent application/provider VM disks. It does not demonstrate a physical HSM, isolated physical machine, cloud KMS certification, high availability or Google EKM API compatibility. The external service's administrator and host remain trusted. Its operator must retain a supported recovery arrangement. Citadel's ordinary data-key material can still enter the Citadel process during authorized operations; only the external root wrapping/HMAC key material is claimed to stay outside the application service.

## Configure an already provisioned Transit service

Use a supported OpenBao deployment with HTTPS and a trusted certificate for its configured hostname. The adapter was qualified against 2.7.3, using integrated Raft storage in the disposable lab. This is a single-node functional test, not a production Raft configuration recommendation. OpenBao 2.7 removed the old file storage backend; no obsolete backend is required by the adapter. Sources: [current Transit API](https://openbao.org/docs/api/secret/transit/), [2.7 release changes](https://openbao.org/blog/release-v2-7-0/), [integrated storage](https://openbao.org/docs/configuration/storage/raft/).

The operator provisions two distinct Transit names:

- Wrapping: `aes256-gcm96`, not derived, exportable=false, allow_plaintext_backup=false and deletion_allowed=false.
- Credential MAC: `hmac`, key_size 32 bytes, the same non-export/backup/deletion restrictions.

Choose and retain an explicit positive version for each. Encryption/MAC requests specify it; decryption verifies the returned ciphertext version. Later key rotation does not silently select a different version. Disabling/trimming the pinned version stops the profile. Updating the pinned versions, endpoint, CA or continuity receipts changes the enrolled identity; an authorized migration protocol is separate work.

Give the application token only read on `MOUNT/keys/WRAP` and `MOUNT/keys/MAC`, update on `MOUNT/encrypt/WRAP`, `MOUNT/decrypt/WRAP` and `MOUNT/hmac/MAC/sha2-256`. Do not give it key creation, export, backup, deletion, rotation or token-administration permissions. Store the token in an owner-only file. Token rotation can preserve the existing cryptographic identity, since the token value is deliberately excluded from that identity.

The operator records two public continuity receipts against the intended keys through a trusted enrollment channel. Encrypt 32 fresh random public bytes under the wrapping key/version with AEAD associated_data equal to the bytes `Citadel OpenBao wrapping identity v1`; retain its `vault:vN:` ciphertext and the original 32-byte public value. Compute HMAC-SHA256 of another 32 public bytes under the distinct MAC key/version; retain that input and the 32-byte MAC decoded from its `vault:vN:` response. These are known public test values, not either private root key. They detect replacement of key material even when names and version numbers are reused. The remote service and its TLS endpoint are trusted; this does not prove that a malicious service operator is executing honest software.

Create an owner-private, single-link JSON file with exactly these fields, using actual completed receipts:

```json
{
  "format":"citadel-openbao-transit-v1",
  "endpoint":"https://kms.example:8200",
  "ca_file":"/var/lib/citadel-external/ca.pem",
  "ca_sha256":"LOWERCASE_SHA256_OF_EXACT_CA_FILE",
  "token_file":"/var/lib/citadel-external/token",
  "mount":"transit",
  "wrapping_key":{"name":"citadel-wrap","version":1,"canary_ciphertext":"ACTUAL_VAULT_V1_CIPHERTEXT","canary_plaintext_hex":"ACTUAL_64_LOWERCASE_HEX_CHARACTERS"},
  "mac_key":{"name":"citadel-mac","version":1,"canary_input_hex":"ACTUAL_64_LOWERCASE_HEX_CHARACTERS","canary_mac_hex":"ACTUAL_64_LOWERCASE_HEX_CHARACTERS"}
}
```

The example placeholders are intentionally not accepted. Configuration, CA and token paths must be canonical absolute owner-private regular files in trusted parent directories. The helper reads them without following final symlinks, rejects duplicate/unknown fields and bounds input/output. The CA digest pins the exact trust bundle, while TLS verifies the server certificate and hostname. Proxy environment variables and redirects are refused. Endpoint/mount/name/version choices come only from this operator configuration, never a remote API caller. No credentials are passed as command-line values.

Verify the configured connection as its application service UID:

```sh
printf '%s\n' '{"operation":"probe"}' | /usr/bin/python3 -I /opt/citadel/scripts/external_kms_provider.py /var/lib/citadel-external/config.json
```

The native caller captures the enrolled provider identity and includes it in each external wrapping, unwrapping and MAC request. The helper rejects a changed configured identity before issuing a remote cryptographic request. Every operation then verifies key metadata and both continuity receipts before secret use. It checks current export/backup/deletion restrictions and version availability. A probe returns a stable identity plus provider `openbao-transit-v1`, hardware_backed=false and non_exportable=true. Here non_exportable describes the checked remote API policy, not resistance to a privileged software-host administrator.

For a fresh empty store:

```sh
export CITADEL_PROFILE=external-root
export CITADEL_ENV=production
export CITADEL_REPLAY_STORE=file
export CITADEL_DEVICE_HELPER=/opt/citadel/scripts/external_kms_provider.py
export CITADEL_DEVICE_CONFIG=/var/lib/citadel-external/config.json
# Supply the device-aware bootstrap hash generated by hash-apikey --stdin.
# Keep CITADEL_MASTER_KEY, CITADEL_ROOT_KEY_FILE and plaintext/development overrides absent.
```

The `CITADEL_DEVICE_*` variable names and `.device-root-v1` marker are retained compatibility names for the existing operation-based custody boundary. `external-root` admits only `openbao-transit-v1`; `device-root` admits only `pkcs11-v1`. Existing stores cannot be silently enrolled or opened through another profile. File-key CLI operations are refused after enrollment. The optional FIPS feature profile does not support this custody adapter.

## Verify through the authenticated API

`POST /api/v2/kms/external-connection/verify` accepts exactly `{}`. A current global administrator is required before and after the bounded probe. Scoped administrators, ordinary readers and supplied endpoint/key overrides are rejected. The response exposes only the verified identity and software-protection flags. A default/device deployment returns 404 for this external-specific operation. It is a verifier for one deployment-configured connection; connection create/get/list/update registries are not implemented.

Public `/health` performs live external readiness work and reports the actual provider, `protection: external-software`, hardware_backed=false and physical_hardware_validated=false. An external outage returns 503. Requests may fail earlier during credential verification if the external credential-MAC operation is unavailable; no successful plaintext is returned and there is no fallback to local root keys.

The encrypted root material retains the existing DeviceWrapped/dkw storage representation and the legacy `HsmBacked` metadata discriminator, which historically covers external HSM **or cloud KMS** operations. Its provider identifier is now the real `openbao-transit-v1`, and human inventory summaries say `external-software`. The discriminator's spelling is not a hardware claim. PKCS11 serialization remains unchanged.

Each wrapping operation authenticates the enrolled identity, canonical Citadel key ID and version as Transit AEAD associated_data. Standard Transit AES-GCM creates and checks ciphertexts; the adapter implements no cipher or padding. Credential MACs use the standard Transit HMAC API. Remote responses, private inputs and tokens are excluded from helper error messages. Per-call HTTP timeouts, response sizes and the inherited 30-second helper deadline bound failures.

## Qualification and remaining scope

`scripts/security/external_kms_vm.sh BASE_INPUTS BINARIES OPENBAO NEW_RESULTS` runs two actual guest kernels on separate retained app/provider disks. The scenario verifies distinct service UIDs, application denial on provider state/TLS private files, authenticated external wrapping/MAC, native ciphertext recovery, rejected unauthorized clients/hostname substitution/key context changes, non-export/backup denial, global-vs-scoped verification, remote outage without plaintext, same-identity token recovery, fresh same-name/version provider substitution denial, direct native startup refusal with retained key metadata unchanged, and original-provider recovery of the exact original ciphertext. The lab retains provider administrative and unseal materials separately from the application disk only because they are disposable test credentials; do not reproduce that operator arrangement as a production design.

The original G33 local minimum—authenticated verify and no fallback—is met for this labeled external-software profile; see [acceptance reconciliation](G33_ACCEPTANCE_RECONCILIATION.md). Broader G32/provider parity remains partial beyond these operations. External asymmetric signing/decapsulation, provider-backed destruction acknowledgments, migration from an existing custody profile, a managed connection registry, multi-node/network-partition operation, production load, hardware assurance and independent validation remain unqualified or unsupported. No live external job or paid service is used.

The campaign verifies ordinary HTTPS authentication and confidentiality. It does not capture/assert the negotiated external TLS key-exchange group, so it makes no claim that this external transport is post-quantum. Native record PQC and external-transport qualification remain distinct.