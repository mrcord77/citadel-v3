# Provisioned API contract fixtures

The schema-only fuzz campaign passed 42,721 generated cases but warned about 42 missing-fixture and 49 mostly-rejected operation memberships. Those memberships represent 62 distinct operations. Random identifiers, unknown key states, invalid signatures and missing deployment configuration can prevent such a campaign from reaching intended behavior; the warning list is not a list of 91 proven implementation defects.

Run the complementary provisioned checks against an isolated disposable server binary:

```sh
python3 scripts/security/contract_fixtures.py /path/citadel-api /path/citadel \
  scripts/security/contract_warning_operations.json /new/results
```

The runner invokes eight existing or focused semantic fixtures, provisions actual keys/credentials/resources and validates real successful requests and responses with Draft 2020-12 and the external OpenAPI reference files. Its default gate requires at least 61 positive warned operations and zero successful-request/response schema mismatches. The original warning snapshot is public, checksum-linked to its source log and separate from test credentials. All results record the binary hashes. `--suite` selects a bounded subset; `--observe-only` permits discovery without a passing qualification verdict. Result folders cannot overwrite prior runs. Required Python packages are jsonschema, referencing and PyYAML.

The core fixture actually encrypts/decrypts original data, signs/verifies a payload and rejects its modification, issues/verifies CNA assertions and rejects modified claims, decrypts fresh sealed claims after verification, reads a durable creation receipt and confirms retained key/credential denials. Other suites retain their original assertions for tenant isolation, handles, version lifecycle, AES/HMAC/RSA/ECDSA/Ed25519 and stored-record migration/recovery. G40's optional `contract_reads` argument adds real positive reads without changing its ordinary authorization campaign.

The provisioned run reaches all 42 missing-fixture operations and 48 of 49 mostly-rejected operations: 61 of 62 distinct warned operations. The remaining external-connection probe deliberately returns 404 in the unconfigured default profile. A real configured-provider positive probe requires its separately deployed provider; historical OpenBao evidence must not be represented as a fresh default-profile pass.

Confirmed contract repairs are narrow: CNA verification takes an `assertion` object plus `signing_key_id`, not `assertion_json`; CNA issuance accepts its sealed-claim key ID/version metadata; threat requests use the closed handler kind set and reject unknown fields. The CNA 422 description also distinguishes cryptographic refusal from malformed JSON. A well-shaped assertion with modified claims really returns 422/valid=false, so structural validity cannot guarantee success.

Per-operation coverage is not every parameter/algorithm/protection combination or all 113 inferred stateful links. This complements the fuzz campaign; it does not inject fixtures into Schemathesis or claim that all original warning counts disappear. It does not replace independent cryptographic validation, timing controls, hardware or multi-host tests. Observations include request/response hashes and schema verdicts, not credentials or assertion values. The original fixture assertions provide the functional evidence; schema matching alone is not the success criterion.