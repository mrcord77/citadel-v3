# Optional ML-KEM provider evaluation

Initialize the pinned source with `git submodule update --init citadel-mlkem-native/upstream`. Build both executables with the same feature selection.

```sh
cargo build --release --locked -p citadel-api -p citadel-cli --features citadel-api/mlkem-native,citadel-cli/mlkem-native
```

The API identifies this configuration as `rustcrypto+mlkem-native` in the health response. Both hybrid suites use upstream's portable C key generation, encapsulation and decapsulation. The build compiles the bundled FIPS 202 implementation twice, once for each parameter set. The C functions receive fixed-size buffers through the private Rust binding. Rust obtains the random seeds from the OS. RustCrypto still handles classical operations, AEAD and ML-KEM key encoding and validation. The ML-KEM-768 conformance tests call the selected provider for all 60 ACVP vectors. The deterministic hybrid fixture generators and diagnostic entry points have their own implementation paths.

The interoperability workflow creates encrypted records and wrapped keys with each binary, rotates keys, restores the writer's backup with the reader's CLI, checks the recovered plaintext and rejects corrupted records. It checks the suite byte in both record and key material.

This evaluation has no independent side-channel sign-off. Upstream proof coverage depends on the implementation and target. The portable C configuration makes no claim to optimized assembly proofs. Performance comparisons measure API capacity. The production default remains RustCrypto ML-KEM 0.3.3.

[Upstream implementation and assurance scope](https://github.com/pq-code-package/mlkem-native/blob/82d6cee6619d1c14ea9eaf438542e2122908de58/SOUNDNESS.md)
