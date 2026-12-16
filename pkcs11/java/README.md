# Java client rehearsal

Run on Linux using JDK 21 with the Citadel Linux token built from `pkcs11/build.py`.

```sh
python3 pkcs11/java/rehearse.py /absolute/citadel-api /absolute/citadel /absolute/libcitadel-pkcs11.so /absolute/jdk /absolute/new-results
```

The coordinator starts a disposable loopback service, creates a domain and scoped signing credential, compiles two Java applications and retains their output and executable hashes. The native binding application loads the module through the JDK's PKCS#11 wrapper, signs an invoice containing zero and high-bit bytes, verifies using the standard Java Ed25519 implementation, verifies through the token and rejects an altered signature. The wrapper is an internal JDK API and needs the explicit module exports in the coordinator.

The separate provider application loads SunPKCS11, lists its services and opens its Java KeyStore. A successful native binding test alone does not qualify application interoperability. The older December 16 module exposed only a KeyStore service with no private-key aliases. The revised module exposes SHA256withRSA and the scoped private key after the coordinator supplies a matching public certificate signed by a disposable local CA. The coordinator retains this earlier control.

The revised Java application signs a binary invoice, verifies through the standard Java implementation, rejects an altered signature and verifies 16 operations across four concurrent Java threads. It then keeps its KeyStore key handle while the coordinator revokes the signing key through Citadel. Another signature must fail. The application checks that Java cannot encode the token private key. A passing receipt requires this final denial. The private key is managed by Citadel; the certificate only associates its public key with the PKCS#11 object for Java compatibility. This test covers the RSA signature provider path. It does not qualify Java Cipher support, broad provider algorithms or physical key non-exportability.

The local JDK package was extracted privately, with absolute configuration symlinks replaced using the matching configuration files extracted from the same package. No global Java installation was changed.
