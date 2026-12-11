# G12 native AES import: boundary and customer fixture

Status: recipient/custody adapter candidate implemented; full native import and
publication are **not implemented**. The Python fixture is not a production client.
This does not qualify G12 or change the existing seed import formats. On Linux the native stage checks passed, including exact-byte interoperability with the independent Python customer fixture. Durable job publication is still pending.

## Product adapter interface (current candidate)

`citadel_keystore::keystore::native_import` provides `ImportScope`,
`ImportRecipient` and opaque `ImportStage`. Trusted management callers use:

```text
Keystore::prepare_native_aes_import(scope, expires_unix) -> ImportRecipient
ImportRecipient::descriptor() -> public descriptor bytes
Keystore::stage_native_aes_import(&mut recipient, &current_scope, encrypted_packet)
    -> ImportStage
ImportRecipient::cancel(&current_scope)
```

The maintained pinned AWS-LC provider decrypts OAEP and unwraps RFC5649 KWP.
Recipient PKCS8 and accepted 32-byte AES material are immediately wrapped through
the existing native parent hierarchy with job/key identity and version binding.
Only ciphertext is serializable; no method returns plaintext material. The
adapter checks exact descriptor bindings, size limits, software profile, native
parent/domain state, existing identities, expiry and scope equality. Exact
ciphertext retries reuse the serialized encrypted stage; a different ciphertext
is refused. Acceptance clears the retained recipient credential. Cancellation
clears both encrypted credential and stage and remains denied after record reopen.

**Controller obligations:** scope equality is not IAM authorization. Reauthorize
the live principal and ring/location policy on every operation, reserve identities,
hold the single-writer lease, and atomically persist this record in authenticated
custody storage before releasing the descriptor or acknowledging a mutation.
Do not deserialize it from customer requests. Old snapshots require the same
external rollback authority as other custody state. The adapter does not write
native metadata, activate keys, issue publication receipts or emit a successful
import audit event. Audit health is checked, but durable publication and required
audit ordering remain unimplemented. Cancellation is pre-publication only; the
future controller must route published jobs to native lifecycle management.
Opaque stages deliberately cannot serve as an activation permit. A failed
controller commit must reload its authoritative record rather than acknowledge
the in-memory mutation. Register retained parent-version dependencies before
acknowledging jobs/stages; this adapter alone does not manage retention inventory.

Coordinator replay, from this exact checkout on the permitted cached build host:

```sh
cargo test --offline -p citadel-keystore native_import --lib
CITADEL_TEST_PYTHON=python3 cargo test --offline -p citadel-keystore native_import_customer_python_interop --lib -- --ignored --exact keystore::native_import::tests::native_import_customer_python_interop
python3 -m unittest discover -s scripts/security -p test_native_aes_import_fixture.py -v
cargo test --offline -p citadel-keystore --lib
```

The explicitly ignored interoperability test sends only a public descriptor to
the existing customer fixture in a Python subprocess. It compares recovered
synthetic material internally; neither secret nor recipient private key is
written to disk. Set `CITADEL_TEST_PYTHON` to the cached environment containing
`cryptography`. Native tests are written, **not run successfully here**. Record
both the default test count (one intentional interop skip) and explicit interop
result; a skipped test is not interoperability evidence. Serialization/reopen
tests are not process-crash, rollback, source-detached restore or retirement
authority qualification. Those remain required alongside the controller below.

## Existing boundaries

- `citadel-kem/managed_import.py:create` retains recipient identity, immutable
  intent, expiry and descriptor before publishing a job. `activate` binds the
  accepted packet digest, commits the unwrapped credential and receipt together,
  and delegates publication to managed provisioning. `cancel` and `status` read
  this retained state. These are Linux provider credentials, not native AES keys.
- `citadel-kem/import_rsa.go` and `import_rsa_kwp.go` use maintained Go RSA and
  Tink RFC5649 wrapping. The descriptor and context bind the approved seed target.
  Merely adding an AES alias to `algorithms` would route AES bytes into seed
  credential construction and is not a valid native import implementation.
- `citadel-keystore/src/keystore.rs:generate_with_parameters` selects material
  by immutable key type, wraps it under the native hierarchy, and writes Pending
  metadata. `provision_symmetric` reserves an identity but generates its own
  material. Neither accepts a wrapped customer import transaction.
- `wrap_secret_key_for` binds native storage to child ID/version and parent
  version. `unwrap_key_version` enforces the corresponding custody boundary.
  Native AES execution additionally checks capabilities, domain, state, policy,
  retained usage and required audit. Preserve these paths after publication.
- Native `activate` is a trusted management primitive. It must not be wired
  directly to an unverified or unaudited import job. Existing native backup,
  revocation, destruction and retirement authorities must cover imported keys.

## Smallest complete native transaction still required

Use a separate native job controller and dedicated recipient credential; keep
the existing provider seed controller unchanged. Initial scope is one new
software `KeyType::Symmetric` AES256 key at version 1 in an authorized native
KEK/domain. No replacement of existing material, imported historical versions,
HSM, external custody, or generated-key provisioning changes are included.

1. Authorize the current principal for import management at the target parent,
   ring and location. Reserve an immutable key ID and job ID, binding issuer,
   domain, parent, purpose, algorithm, protection, expiry and recipient SPKI.
   Retain encrypted recipient material and intent atomically before releasing
   a public descriptor. Use the existing single-writer lease.
2. On submit, recheck current caller authority and all bindings before unwrap.
   Bound input first. Use maintained RSA-OAEP-SHA256/MGF1-SHA256 plus AES256-KWP;
   decrypt only in recipient memory and require exactly 32 bytes. No raw-material
   HTTP, CLI argument, response, log, plaintext staging file or export operation.
3. Stage native hierarchy-wrapped material and the accepted packet digest under
   the reserved identity in one recoverable transaction. Store origin/import
   provenance in dedicated immutable state, not caller-editable labels. Persist
   the wrapping parent version and never reinterpret a KEM seed as an AES key.
4. Publish only after current scope, expiry/cancellation, parent lifecycle,
   native policy, retirement authority and required audit succeed. Retain one
   final operation receipt. A lost response must return that same result; a
   different packet or retired/tombstoned identity must never replace material.
5. Cancellation before publication must durably deny future publication and
   retire the staged recipient credential. After publication, cancellation
   cannot erase the receipt or revoke the key implicitly. Use native lifecycle
   operations. Restart reconciliation must not activate unaudited staged state.

The job store, native key store and audit do not currently share a transaction.
A durable intent/stage/publication journal and reconciliation protocol are
therefore necessary. Do not label a low-level material insertion helper a
complete import transaction. Coordinate shared native publication changes with
the G13 owner; their tree is outside this assignment.

## Executable customer fixture interface

`scripts/security/native_aes_import_fixture.py` provides:

```python
packet = wrap(approved_descriptor_bytes, approved_sha256, synthetic_key_bytes,
              now_unix=customer_current_unix_time)
```

The test-only descriptor requires exact fields: `format`, `suite`, `job_id`,
`key_id`, `parent_id`, `domain_id`, `issuer_id`, `algorithm`, `protection`,
`expires_unix`, `public_key`. IDs are lowercase 128-bit hex; SPKI is base64 RSA3072
with exponent 65537. The test profile is `aes-256-gcm` / `software`, with no more
than seven days remaining lifetime. The approval hash covers exact descriptor
bytes. OAEP's label is SHA256 of the fixture domain separator followed by those
same bytes. This is a draft binding for interoperability development, not a
released wire format or a Google-compatible packet.

The encrypted payload is 384 bytes of RSA-OAEP-wrapped random 32-byte wrapping
key followed by 40 bytes of RFC5649-wrapped AES256 material. The returned object
contains only format, job ID, descriptor hash and base64 ciphertext. Customer
approval authenticates the recipient descriptor; public-key encryption does not
authenticate a submitting principal. Server authorization remains mandatory.

The fixture uses cached `cryptography`/OpenSSL; it implements no padding or cipher.
Python secret-memory zeroization is not guaranteed. Use only synthetic inputs.
Tests check exact material recovery, profile/length/expiry refusal, descriptor
approval, scope binding and the repository's pinned public KWP positive vectors.
This is customer-side reference evidence, not cross-provider native interop.

Run from the checkout:

```text
python -m unittest discover -s scripts/security -p test_native_aes_import_fixture.py -v
```

## Qualification handoff

The Linux coordinator exercised native negative, retry and cancellation controls and the separate Python-to-Rust wrapped-packet interop. Next implement
the journal and native publication adapter with targeted tests before an endpoint.
Compare this customer's packets with the native maintained-provider recipient.
Retain exact pre-import invoices and verify native operations, process restart,
source-detached backup restore, scope withdrawal, invalid length, wrong recipient,
expired jobs, cancellation, accepted-packet conflicts and retirement. Exercise
each durable cut (job, accepted packet, wrapped stage, native publication, audit,
final receipt) and exact retry. Include audit/storage unavailable cases and
unchanged existing seed import regression. The normative A6 exactly-one-result
and lifecycle gates remain open until these tests pass on the exact candidate.
