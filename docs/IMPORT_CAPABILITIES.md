# G12 import methods, target material and protection

Research snapshot: December 10, 2026. Baseline af3f011b51baa4c192555381443a348eb25fb622. Direct RSA qualification preceded the bounded RSA+KWP extension; see the customer import profile for current semantics. This inventory distinguishes an import wrapping method from the algorithm of the imported key and the protection of its destination. It is not a certification or Google client compatibility claim.

Google documents these RSA wrapping methods: RSA_OAEP_3072_SHA1_AES_256, RSA_OAEP_4096_SHA1_AES_256, RSA_OAEP_3072_SHA256_AES_256, RSA_OAEP_4096_SHA256_AES_256, RSA_OAEP_3072_SHA256, RSA_OAEP_4096_SHA256. The AES variants use OAEP to wrap an AES key and AES-KWP for the target material. The direct methods wrap the material in OAEP. Source: https://docs.cloud.google.com/kms/docs/key-wrapping and https://docs.cloud.google.com/sdk/gcloud/reference/kms/import-jobs/create .

The preview quantum-safe methods use X-Wing, ML-KEM-768 or ML-KEM-1024 with HKDF-SHA256 and AES-256-GCM. Google restricts these methods to SOFTWARE protection. Source: https://docs.cloud.google.com/kms/docs/quantum-safe-key-import .

General import destinations can be SOFTWARE, HSM or HSM_SINGLE_TENANT subject to the algorithm/protection compatibility matrix. External keys cannot be imported into Cloud KMS. Public-key asymmetric import material uses PKCS8 DER; symmetric material uses raw bytes. Source: https://docs.cloud.google.com/kms/docs/key-import .

## Citadel inventory and selected extension

### KEM provider seed imports

| Wrapping method | Imported material | Software single | Software guarded/release | HSM / external |
| --- | --- | --- | --- | --- |
| Existing HPKE X-Wing | X-Wing seed 32 | Existing qualified | Existing qualified | Unsupported |
| Existing HPKE ML-KEM-768 | ML-KEM-768 seed 64 d||z | Existing qualified | Existing qualified | Unsupported |
| Existing HPKE ML-KEM-1024 | ML-KEM-1024 seed 64 d||z | Existing qualified | Existing qualified | Unsupported |
| Existing HPKE X-Wing | Experimental opt-in HQC seed 32 | Existing experimental | Existing experimental | Unsupported |
| Candidate RSA3072/OAEP-SHA256 | Each of the three standard seed targets above | Qualified bounded extension | Rejected explicitly | Unsupported |
| RSA4096/direct SHA256 | Any material | Unimplemented | Unimplemented | Unsupported |
| RSA3072/OAEP-SHA256 + AES256-KWP | The same three standard seed targets | Bounded software extension | Rejected explicitly | Unsupported |
| RSA4096 plus AES-KWP, or any SHA1 method | Any material | Unimplemented | Unimplemented | Unsupported |
| Any import method | Native managed AES/HMAC/RSA/EC/Ed25519 key material | Unimplemented by this provider import path | Unimplemented | Unsupported |

Guarded and release refer to the provider's software custody modes. Citadel's KEM seeds have their own import encoding.

### Native REST import

| Destination and transport | Supported material | Qualification |
| --- | --- | --- |
| Single-writer native file store, RSA-OAEP-3072/SHA-256 with MGF1-SHA-256 and AES-256-KWP | A new version-1 managed AES-256-GCM key | The signed d09b748 API imported customer material, decrypted the original invoice, and recovered after master rekey and archive restore. [Signed software rehearsal](https://github.com/mrcord77/citadel-v3/actions/runs/49321950191) |

The native operation requires an active software wrapping parent with an enrolled retention inventory, a location grant and the required credential permissions. Its scope is new managed AES keys. HMAC and asymmetric private key import, replacement of historical versions, and import into PostgreSQL, hardware or external custody remain outside this controller's supported matrix. [Native AES import contract](NATIVE_AES_IMPORT_HANDOFF.md)

### Provider transport qualification

The smallest extension uses the maintained standard library crypto/rsa and crypto/x509 in the repository-pinned Go1.26.12 toolchain. There is no custom OAEP padding implementation or additional dependency. Exact provider version/build receipts are retained with the candidate; independent OpenSSL checks verify the bytes. Provider API source: https://pkg.go.dev/crypto/rsa@go1.26.12 .

The original HPKE method remains default. RSA requires explicit selection. Existing job authorization, recipient identity, resource context, approved customer version, expiry, operation receipts and publication verification remain mandatory. RSA import rejects the guarded/release and HQC combinations rather than downgrading their custody.

The existing public descriptor and envelope retain their v1 formats. Suite identifies RSA-OAEP-3072-SHA256-Citadel-context-v1. The OAEP label is SHA256 of the existing importInfo(job): the ASCII domain separator `Citadel customer seed import v1`, a NUL byte, then canonical Go JSON of the descriptor. That authenticates job ID, target algorithm/version, destination context and recipient SPKI together. Ciphertext is the standard fixed384-byte RSA encoding, MGF1/SHA256 and OAEP/SHA256. An independent sender must verify the descriptor fingerprint, reconstruct the canonical descriptor bytes, hash the domain-prefixed bytes, and pass the resulting32-byte label to OAEP. The independent Python/OpenSSL helper reads the authenticated canonical file directly to reproduce those exact bytes.

Google's direct RSA import uses its own packet/label contract. Citadel's context-bound seed packet is not claimed to be directly acceptable to Google, nor a Google packet acceptable to Citadel. RSA transport is classical, so an explicit RSA import does not have the quantum-safe transport assurance of the default HPKE path.

## Next extensions, in order

1. Qualify this bounded transport through independent OpenSSL, existing custody rejection, restart/cancellation/expiry and two-boot exact-message recovery.
2. Add RSA4096/SHA256 only if an actual deployment needs it, retaining the same job binding and independent checks.
3. Design native managed AES material import as a separate immutable key-purpose operation, including required audit and native backup; avoid treating a KEM seed as a symmetric data key.
4. Consider standardized RSA+AES-KWP for larger material using a maintained library and independent official importer. No custom padding or key-wrap construction.
5. Hardware/external protection requires a real provider and custody rehearsal; software tests cannot supply that capability.

## RSA+KWP bounded extension

`rsa-oaep-3072-sha256-aes256-kwp` adds only standardized wrapping of the existing software seed targets, using maintained pinned Tink Go 2.9.0 KWP and the existing Go RSA provider. It preserves the approved descriptor/context label and therefore is not Google's wire protocol. No native key import or hardware profile is implied. Exact target32/64-byte seed checks and an exact32-byte AES key requirement prevent exposing a short-wrap interface. Google recommends the analogous 3072/SHA256/AES256 composition; Citadel's default remains quantum-safe HPKE.

The published checksum-pinned C2SP AES-KWP corpus is unchanged. The AES256 provider scope checks 10 exact positive vectors and 69 invalid vectors; 15 valid inputs shorter than 16 bytes are outside Tink's wrapping policy and Citadel's narrower seed profile. The independent OpenSSL EVP reference checks all 25 valid AES256 vectors (including those 15 short inputs) and rejects all 69 negatives. Three-target customer/recipient interop verifies both directions and exact original seed recovery. The new VM selector explicitly verifies suite and424/456-byte packets before executing the existing lifecycle/recovery controls. None of these checks is a module validation or independent security audit.
