# Application integration guide

Clients using the optional PostgreSQL metadata profile must retain one `Idempotency-Key` per intended create or label change and reuse it after an uncertain result. Committed metadata changes have a durable outbox event. Consumers deduplicate the immutable event ID before acknowledging its current lease. [Metadata client and consumer contract](docs/POSTGRES_CATALOG.md)

Citadel exposes a managed-key HTTP API, a Rust envelope library, a CLI and an optional Linux provider service. Select the interface according to which component owns authorization, key lifecycle and persistence.

Applications with a pinned external workload issuer can use [short-lived record access tokens](docs/WORKLOAD_IDENTITY.md).

## Managed encrypted records

Applications that need Citadel to enforce tenant credentials, rotation and revocation should use the record API. Provision the hierarchy `Root -> Domain -> KeyEncrypting -> DataEncrypting` with an administrator, then issue separate application credentials with the required domain and scopes.

- A writer needs `record-write` and `encrypt` for record creation.
- A reader needs `record-read` and authorization for the record's domain.
- Keep the returned encrypted blob, record identifier, AAD and context together. Store an application revision alongside them.
- A stored-record read may be repeated while authorization and its key hierarchy remain valid.
- The legacy `/api/decrypt` message path consumes a replay claim. A second successful use of the same message is refused.

The v1 record routes use the locally managed hierarchy.

```text
POST /api/v1/keys/{key_id}/records/{record_id}/encrypt
POST /api/v1/records/{record_id}/decrypt
```

The create body contains a UTF-8 `plaintext` string, `aad` and `context`. The read body contains the saved `blob`, `aad` and `context`. Verify the recovered string against the application's expected bytes. For binary input, choose a stable encoding at the application boundary and record it in application metadata.

The [OpenAPI contract](scripts/security/openapi.yaml) describes ordinary API operations. The [tenant record contract](citadel-kem/TENANT_RECORDS.md) specifies opt-in v2 provider records. The [invoice scenario](citadel-kem/hqc/invoice_scenario.py) is an executable example with scoped credentials, SQLite storage and exact file comparisons.

### SQLite objects protected by a customer key

The [Python reference application](examples/managed_objects.py) assigns a provisioned data-encrypting key to a named bucket. The assignment command can be repeated with the same key. Changing the assigned key requires an explicit migration. Each stored object binds its bucket, name and assigned key to its authenticated ciphertext. Object names are create-only within the bucket.

An operator provisions the Citadel hierarchy, then runs the assignment below. Give the writer a domain-scoped record-write credential and the reader a domain-scoped record-read credential. The application reads the credential from its environment for each command. Use an HTTPS service origin with a trusted certificate.

```sh
python3 examples/managed_objects.py objects.db assign billing "$CITADEL_DATA_KEY_ID"
# With the writer credential in CITADEL_API_KEY
python3 examples/managed_objects.py objects.db put billing december < invoice.txt
# With the reader credential in CITADEL_API_KEY
python3 examples/managed_objects.py objects.db get billing december > recovered.txt
cmp invoice.txt recovered.txt
```

A Node.js application can use `examples/record_client.mjs` to create and open the same native v1 blobs. The application supplies the key assigned to the resource and persists the returned blob. Use the same record ID, associated data and context for every read of that record. Supply the appropriate scoped credential for each operation. The client requires an HTTPS origin and refuses redirects.

```js
import { recordClient } from "./examples/record_client.mjs";

const origin = process.env.CITADEL_API_URL;
const key = process.env.CITADEL_DATA_KEY_ID;
const writer = recordClient(origin, process.env.CITADEL_WRITER, key);
const reader = recordClient(origin, process.env.CITADEL_READER, key);
const blob = await writer.encrypt("invoice-17", "Paid in full", "billing", "invoice-v1");
const message = await reader.decrypt("invoice-17", blob, "billing", "invoice-v1");
```

Revoking a reader blocks that identity. Revoking the bucket's key blocks even a surviving reader from opening objects encrypted under that key. The application database retains ciphertext. Protect access to the local database, its assignment records, the credential environment, and any recovered files. The example uses UTF-8 objects and a single SQLite database. This is a self-hosted integration. The [functional rehearsal](scripts/security/managed_objects_recovery.py) also checks key rotation, cross-domain denial, object substitution and restart.

### Client-side envelope encryption with Tink

The [Tink adapter](examples/tink_envelope.py) lets an application encrypt binary
data locally using upstream Tink's AES-256-GCM envelope primitive. For each
encryption Tink generates a fresh data key. Citadel protects that key with the
assigned native record key. Only the serialized data key crosses the record API.
Keep the resource ID, associated data, wrapping key ID and the returned Tink
ciphertext for recovery. The key-wrapping context is specific to this adapter.

Install `tink==1.16.1` in the application environment. Configure its HTTPS origin
and scoped credential as in the SQLite example. Use the writer for encryption
and the reader for decryption. The example CLI buffers one file in memory.

```sh
python3 examples/tink_envelope.py encrypt "$CITADEL_DATA_KEY_ID" billing/receipt --aad generation-2 < receipt.pdf > receipt.tink
python3 examples/tink_envelope.py decrypt "$CITADEL_DATA_KEY_ID" billing/receipt --aad generation-2 < receipt.tink > recovered.pdf
cmp receipt.pdf recovered.pdf
```

The [Go example](examples/tink-go/main.go) reads the same wrapping format using
Tink Go. Build with `(cd examples/tink-go && go build -mod=readonly -o /tmp/citadel-tink-go .)`
and run `/tmp/citadel-tink-go decrypt "$CITADEL_DATA_KEY_ID" billing/receipt generation-2`.
Pass the ciphertext on standard input. The client uses system TLS trust; the
cross-language rehearsal also checks rejection of an untrusted test certificate.

Citadel checks access on each unwrap. The application is responsible for protecting
its plaintext and in-process data keys. The recovery test exercises a 3 MiB object,
key rotation, restart, reader revocation, wrapping-key revocation, incorrect
associated data, wrong resource and modified ciphertext. [Tink client-side KMS documentation](https://developers.google.com/tink/client-side-encryption).

## Provider-backed records and wrapping keys

Build the Linux API with `--features hqc-records` when using the experimental X-Wing/HQC path. Enroll providers and give the API the operator-controlled binding manifests. A default Cargo or Docker build does not enable this feature.

The provider service uses versioned public keys and decapsulation endpoints on a Unix socket. It checks the calling UID. Remote provider links add pinned mutual TLS. The application still supplies its Citadel credential and domain permissions. [Provider provisioning](citadel-kem/README.md)

A project KEK can be migrated while retaining existing v1 application records. Preparation creates a candidate without changing the live key. Both provider custodians approve the reviewed request, and commit verifies the candidate before publication. [Staged project migration](citadel-kem/STAGED_LIVE_KEK.md) | [Request approval](citadel-kem/REQUEST_APPROVAL.md)

Record formats and their parent wrapping keys have separate protection choices. Inventory both before retiring a provider. [Migration and retirement](MIGRATION.md)

## .NET stored records

The .NET 10 example accepts the same native v1 record blobs as the Python application. It sends the scoped credential over HTTPS and returns the encrypted blob to the caller for storage. Its asynchronous API supports cancellation and checks the assigned key on both encryption and decryption. [Build and usage](examples/dotnet/README.md)

## Java stored records

The [Java reference client](examples/java/README.md) reads and writes native v1 records over HTTPS. Its command-line example accepts and emits UTF-8 JSON. The application supplies the scoped credential and retains the encrypted blob. Java and Python opened each other's invoices on a Linux guest, including a message containing Greek characters, emoji and a NUL. The same service recovered historical records after key rotation and restart. Withdrawing the credential or the key denied the read.

## Rust library

The library provides encryption primitives without the HTTP service's tenant credential or managed-key policy. Use the typed SDK API.

```rust
use citadel_envelope::{Aad, Citadel, Context};

let engine = Citadel::new();
let (public_key, secret_key) = engine.generate_keypair();
let aad = Aad::for_database("invoices", "INV-017", "payload");
let context = Context::for_application("billing", "production");
let encrypted = engine.seal(&public_key, b"invoice", &aad, &context).unwrap();
let recovered = engine.open(&secret_key, &encrypted, &aad, &context).unwrap();
assert_eq!(&recovered[..], b"invoice");
```

Add `citadel-envelope` as a workspace/path dependency or use the intended released package version. The CLI builds as `citadel` from `citadel-cli`; current commands include key lifecycle, doctor, backup, replay and migration.

## Failure handling and monitoring

Applications using managed AES can create a `Symmetric` key under their KEK, encrypt byte strings through `/api/v2/kms/keys/{id}/symmetric-encrypt` and store the returned blob and AAD in their record. Repeated reads use `/api/v2/kms/keys/{id}/symmetric-decrypt` with a separate `data-decrypt` credential. Preserve every referenced version during rotation and restore. The SQLite invoice rehearsal exercises this path with ciphertext stored in the application database. [Managed AES contract and replay](docs/MANAGED_SYMMETRIC.md)

Check HTTP status before using any response as plaintext. Retry rules differ by operation, so preserve operation IDs for retained revocation requests and resume recorded migration state. A successful health request establishes service readiness within that handler's scope.

Operators can run the [provider diagnostic](scripts/ops/README.md). An authorized record canary checks that its current policy and grants permit exact recovery. Deployments should observe both and retain the request ID from generic application failures.

The December 8 local tests checked exact records after provider outages, complete service restore, container and pod replacement, and Windows restart. [Deployment scope](deploy/VALIDATION.md) | [Security limits](SECURITY.md)
