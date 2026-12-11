# Default stored-record read

An application stores the encrypted blob and supplies the record ID, associated data and context on each read. Citadel authenticates the calling credential, checks its domain and authorizes the key operation. The application owns permissions between individual records in the same authorized domain.

```mermaid
flowchart TD
    A["Application supplies credential, record ID, blob, AAD and context"] --> B["API checks credential and record-read scope"]
    B --> C["Resolve key domain and authorize decryption"]
    C --> D["Keystore validates capability, key ID and domain"]
    D --> E["Check key state, select stored version and unwrap key material"]
    E --> F["Open envelope with suite, record binding, AAD and context"]
    F --> G["Return authenticated plaintext"]
```

| Review boundary | Where to follow it |
|---|---|
| Route and caller | Follow `required_scope` in `citadel-api/src/scopes.rs`, then `auth_middleware` in [request authorization](../citadel-api/src/request_authorization.rs) and `decrypt_record` in [record operations](../citadel-api/src/record_operations.rs). Credential rejection can return HTTP 401 before the decrypt handler runs. External credential storage also brings its authoritative snapshot and revocations into scope. |
| Domain and operation | `decrypt_record` passes the route's record ID through `StoredRecordV1`. In `decrypt_data_inner`, domain access and the state enforcer issue the authorization context. |
| Key custody and envelope | Follow `decrypt_authorized_for` and `decrypt_for` in [record_crypto.rs](../citadel-keystore/src/record_crypto.rs), then `unwrap_key_version` and `open_for_version` in [keystore.rs](../citadel-keystore/src/keystore.rs). The protected file profile includes the master-key configuration and the wrapping hierarchy. The API returns plaintext after envelope authentication succeeds. |
| Response behavior | `decrypt_for` in the API applies dummy work and a response deadline. Work that exceeds the deadline can take longer. Review authentication and middleware errors separately from cryptographic failures. |

## Provider assurance

Default A3 combines X25519 with ML-KEM-768. A4 combines P-384 with ML-KEM-1024. The default envelope build pins RustCrypto ML-KEM 0.3.3. Its maintainers report that this implementation has never been independently audited. Known-answer tests and interoperability receipts establish behavior on their recorded cases. The `mlkem-native` feature selects a separate provider configuration and needs its own binary identity and qualification. [Provider decision](../PROVIDER_DECISION_LOG.md), [pinned upstream warning](https://docs.rs/crate/ml-kem/0.3.3)

The large whole-key timing difference has an identified public-input contribution. The historical final-private-byte observation remains unresolved. The reviewed evidence establishes neither private-key recovery nor plaintext disclosure. [Timing evidence and closure criteria](../TIMING.md#evidence-available-for-the-private-byte-finding)

The proposed initial review covers the default record API, its reachable dependencies, credential authority and configured key storage. Device custody, provider-backed X-Wing, experimental HQC, FIPS-feature builds, FFI and legacy message operations each need a separately stated scope. Review any shared code reachable from the default path even when another profile also uses it.

## Reproduce the user-visible behavior

Run the [README example](../README.md#quick-start) against the disposable local development service. It submits the same encrypted invoice before and after credential revocation. A second authorized reader must still recover the exact message. This control catches a service that appears to enforce revocation by making the record unreadable to everyone. For rotation, stale backups and restart coverage, use the [existing stored-record lifecycle scenario](../scripts/security/stored_records.py).
