# OpenSSL application compatibility

`rehearse.py API CLI MODULE PROVIDER NEW_RESULTS` uses a real OpenSSL 3 command-line application and an independently packaged pkcs11-provider against disposable Citadel keys. Run it in Linux. Paths must identify existing compiled executables and libraries. It privately provisions an API token, writes a temporary OpenSSL configuration, exercises the client, and deletes that configuration. Reports redact its disposable credential.

The December 16 run used OpenSSL 3.5.5 and Ubuntu pkcs11-provider 1.2.0-1. Ed25519 signing through the token passed independent verification. RSA-OAEP recovered a binary invoice exactly. Eight signs across four concurrent processes passed. ML-DSA-65 signing through the token verified using the OpenSSL default provider. Altered messages and revoked signing were rejected.

The client provisions keys with the Citadel API. It does not test PKCS#11 key generation. Multi-process requests have independent module state. It does not establish thread safety inside one application. Failed configuration runs were retained in Downloads/Citadel_Stage1_ICM/runs/dec16-openssl. PASS is based on completed operations and expected negative results, with executable and library hashes in receipt.json. A 12-second timeout produces failure, never a pass.

Replay from the repository root with a fresh results directory.

```sh
python3 pkcs11/openssl/rehearse.py "$API" "$CLI" "$MODULE" "$PROVIDER" "$OUT"
```

The provider was obtained using `apt download pkcs11-provider` and extracted privately with `dpkg-deb -x`. Its package, extracted library and reports reside on C:. No system provider configuration was replaced.
