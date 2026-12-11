# Java managed stored-record client

This example calls Citadel's native v1 stored-record API. Citadel encrypts and decrypts; the Java application keeps the returned opaque JSON blob in its own database or object store. It uses the same contract as `examples/managed_objects.py` and `examples/record_client.mjs`. This is not a Google KMS SDK or a local ML-KEM implementation.

Use a supported JDK 21 or newer. Gson 2.15.0 parses/serializes JSON; its published annotation dependency is pinned too. `DEPENDENCIES.sha256` fixes both Maven Central artifacts. The build script verifies every cached/downloaded jar before compiling with warnings treated as errors. It does not install Java or change a system trust store.

```sh
JAVA_HOME=/absolute/path/to/jdk bash examples/java/build.sh /absolute/dependency-cache /absolute/classes
export CITADEL_ORIGIN=https://citadel.example
export CITADEL_KEY_ID=0123456789abcdef0123456789abcdef
# Set CITADEL_CREDENTIAL through the deployment's secret mechanism, not a CLI argument.
export CLASSPATH=/absolute/classes:/absolute/dependency-cache/gson-2.15.0.jar:/absolute/dependency-cache/error_prone_annotations-2.50.0.jar
"$JAVA_HOME/bin/java" -cp "$CLASSPATH" org.citadel.examples.RecordDemo < public-demo-command.json
```

A nonsecret example command:

```json
{"operation":"encrypt","record":"invoice-306","aad":"tenant-one/invoice-306","context":"citadel-java-record-v1","plaintext":"Public demonstration only"}
```

The result is the encrypted record blob. To recover it, use `operation: decrypt`, the exact original record/AAD/context, and put that blob under `blob` instead of `plaintext`. The CLI intentionally outputs requested plaintext on standard output; route that stream as application data and do not send it to logs. Credentials are read from the environment and are never accepted as command-line arguments. Plaintext commands use standard input.

For library use, instantiate `CitadelRecordClient(URI, credential, canonicalKeyId)` in a try-with-resources block. Call `encrypt(id, plaintext, aad, context)` to get a Gson JsonObject, and `decrypt(id, blob, aad, context)` to recover a String. Keep blobs losslessly; do not retype nested numbers through a floating-point representation. The helper checks the returned/assigned key ID; the service cryptographically checks record identity, original key version, ciphertext, AAD and context. Rotation keeps historical blobs usable until the relevant authority/version is withdrawn.

The endpoint must be an HTTPS origin with no credentials, path, query or fragment. The JDK performs certificate-chain and hostname verification using its configured trust anchors. Private CA deployments may supply a correctly managed JDK trust store; there is no insecure-certificate option. Every redirect is refused and bearer credentials stay at the configured origin. Requests have a 30-second completion deadline and 10-second connect timeout. Responses are bounded to 4 MiB before collection, invalid UTF-8/JSON is refused, record IDs to 256 UTF-8 bytes, plaintext to 1 MiB, AAD to 64 KiB and context to 4 KiB. Empty plaintext is supported. Invalid Unicode is rejected rather than silently replaced. These are conservative example-client limits; the server's independently configured limits still apply.

Use narrowly scoped `record-write` and `record-read` credentials restricted to the assigned domain. Native `data-encrypt`/`data-decrypt` scopes are for different endpoints. Revoke the credential to deny future calls; revoking the key also prevents recovery with another caller. This API is repeat-readable stored records, not the single-use managed-message consumption protocol.

Qualification uses `scripts/security/java_record_client.py`. It runs the unmodified native API behind a disposable TLS endpoint, independently writes/reads records with Python and Java in both directions, verifies exact Unicode/NUL/empty text, old/new versions after rotation and process restart, checks ciphertext/record/AAD/context/key substitution, revoked credentials/keys, TLS trust and hostname failures, redirects with an untouched sink, malformed/oversized responses, and local bounds. It retains failed fixture setups. Its local TLS proxy is a test fixture, not a production reverse proxy recommendation.

The tested environment and exact JDK/jar/class/API hashes belong in the run receipt. This example does not establish hardware custody, multi-host availability, Java-on-VM operation, Google client compatibility, provider timing safety or an independent security review. A host run does not certify Linux filesystem permissions on a Windows-mounted results directory.

Dependency sources: [Temurin releases](https://adoptium.net/temurin/releases?version=21), [Gson releases](https://github.com/google/gson/releases), [Maven Central Gson artifact](https://repo.maven.apache.org/maven2/com/google/code/gson/gson/2.15.0/).
The command-line example writes UTF-8 bytes even when the process has an ASCII console locale. To repeat the guest comparison, build the classes with the script above, then use JDK 21's jlink to create a Linux runtime with modules java.base, java.net.http, java.logging, jdk.crypto.ec and jdk.unsupported. Set `CITADEL_VM_JAVA_RUNTIME` to that runtime, `CITADEL_VM_JAVA_CLASSES` to the class directory and `CITADEL_VM_JAVA_DEPS` to the pinned dependency directory when running `scripts/security/clean_restore_vm.sh`. The guest runs the TLS interoperability checks and returns a checksummed `java-client.json`.
