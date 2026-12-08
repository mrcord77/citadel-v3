# Opt-in tenant records using X-Wing

A Linux Citadel API can require both an existing Citadel record key and a separate X-Wing provider to open a record. This is a new, experimental record format. A3/A4 v1 endpoints remain available. Applications opt in for each new record by writing through v2 and storing the complete returned JSON.

## Enroll the workload

1. Build the API with `cargo build --locked -p citadel-api --features kem-records`. Run the API under a dedicated non-root UID. An API configured for these records refuses to start on a build without support or with the FIPS feature.
2. Create a Citadel domain and data-encrypting key per tenant through the existing API. Issue credentials restricted to that domain and to `record-write` or `record-read`.
3. Provision a fresh X-Wing version for each logical key following the [provider guide](README.md). Configure its allowed UID as the API workload. Keep its seed readable only by its provider identity and the trusted operator. The service receives the API's UID for every tenant. Citadel enforces tenant authorization before selecting the provider.
4. Set `CITADEL_KEM_BINDINGS` to the absolute path of a root-owned JSON file. Use root-owned ancestor directories, no symlinks, and no group/world write access to the file. Keep socket paths under operator-controlled directories. Load the bindings on API startup. Use the actual IDs from provisioning in place of the example values.

```json
[{
  "domain": "11111111111111111111111111111111",
  "key_id": "22222222222222222222222222222222",
  "version": "xwing-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "socket": "/run/citadel-kem/tenant-a.sock"
}]
```

A binding is for the v2 record purpose only. The service checks the authoritative Citadel domain and pins the public key digest on write. A version can appear in only one binding. A new **Citadel logical key version** under the same binding can still open earlier records. **Replacing the provider fingerprint** removes access to records made with the old binding. Provision a new logical key for a new provider version and retain old bindings while their records are needed.

## Write and read

| Operation | Endpoint | JSON body |
|---|---|---|
| Write | `POST /api/v2/keys/{key_id}/records/{record_id}/encrypt` | `{"plaintext":"invoice data","aad":"customer","context":"billing"}` |
| Read | `POST /api/v2/records/{record_id}/decrypt` | `{"blob":<complete returned object>,"aad":"customer","context":"billing"}` |

The application supplies the expected record ID from its lookup. A successful read returns the original UTF-8 string in `plaintext`. Maximum plaintext is 512 KiB, with at most 64 KiB of combined AAD and context on write. A disabled or unreachable provider blocks the operation. Clients should retain the stored record on a failed read. As in v1, the application controls per-record permissions within a domain and must select the current revision.

## Stored representation

The `format` is `citadel-record-xwing-v2`. The API encapsulates to the enrolled X-Wing public key and uses the resulting 32-byte shared secret to encrypt a fresh 32-byte data key with AES-256-GCM. The data key encrypts the UTF-8 payload using a separate random nonce. The API stores the KEM ciphertext and wrapped data key inside a normal authorized Citadel key envelope with a distinct v2 purpose. Ciphertexts for the v1 record and message purposes cannot be substituted. The protected envelope binds the logical key version. The AES-GCM associated data is the SHA-256 digest of seven length-prefixed fields in order: format, authoritative domain, logical key ID, provider version, record ID, caller AAD and context. Each length is an unsigned eight-byte big-endian byte count. Both AES-GCM values carry the 12-byte nonce followed by ciphertext and a 16-byte tag.

The public JSON contains `format`, `provider_version`, `protected_key` and `payload_hex`. The API sees authorized plaintext and transient data keys. Both the API process and the operator's manifest are trusted. A compromised shared API identity can reach the sockets assigned to that workload. Separate administration and isolated workload identities are required when tenants must remain isolated from a compromised API.

## Qualification and recovery boundary

The [two-tenant exercise](../scripts/security/tenant_kem_records.py) uses separate service UIDs, real domain credentials, the shipping HTTP API and two provider processes. Run it on disposable Linux as root with the API and Go service binaries as arguments. In the existing QEMU lab set `CITADEL_KEM_VM_CASE=records` and run `bash citadel-kem/interop/vm.sh PROVIDER_BINARY API_BINARY`.

The guarded profile checks a separate witness before key use after restore. The v2 migration endpoint supports verified same-domain migration from v1 or v2. The original single-authority profile can still be rolled back by a stale authority. See [guarded provisioning, migration, retirement and deployment qualification](GUARDED_RECOVERY.md). Production capacity and independent operator sign-off remain deployment-specific.

For the experimental policy that requires a separate HQC provider as well as X-Wing, see the [native tenant API build and enrollment procedure](hqc/README.md#native-tenant-api).

## Current operational checks

The operator diagnostic checks transport and enrolled public-key identity.
An authorized exact-content record canary checks decryption readiness. These
measure different conditions. A ready provider can still deny a record whose
release grant is absent.

The integrated [invoice rehearsal](hqc/INVOICE_REHEARSAL.md) exercises that
distinction and complete recovery of both providers on new kernels. The
replacement clerk recovers the exact original invoice, the revoked contractor
stays denied, and fresh custodian signatures authorize reads after restored
grants are withdrawn. Recovery uses current provider witnesses and credential
authority. The [upgrade register](UPGRADE_STATUS.md) tracks deployment limits.
