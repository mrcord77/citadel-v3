# Versioned KEM service for Linux

This opt-in component lets a local workload retrieve a public key and decapsulate with the matching private key. It supports X-Wing, ML-KEM-768 and ML-KEM-1024 through Cloudflare CIRCL. Each process serves one immutable version for one authorized Linux UID. The service checks kernel peer credentials on its inherited Unix listener. Use distinct workload UIDs for different trust domains. Existing A3/A4 records continue to use the record API. The optional [v2 tenant record integration](TENANT_RECORDS.md) binds a Citadel domain and logical key to a specific X-Wing provider. Provider backup and disable state are administered separately.

Choose [guarded enrollment](GUARDED_RECOVERY.md) when a stale provider authority must remain unable to reactivate a disabled key. The single-authority commands below retain their original semantics.

## Deployment and recovery scope

The experimental hqc-records API and HQC-enabled service add a policy requiring
both X-Wing and HQC for records or project wrapping. The original A3/A4
envelope remains separately supported. See the [upgrade register](UPGRADE_STATUS.md)
for completed migration, custody and deployment work.

Operators can probe configured provider links using [provider_health.py](../scripts/ops/provider_health.py).
It checks the enrolled public-key identity through the API workload's link.
An authorized canary that checks exact plaintext tests the required grants and
record policy as well.

The [invoice VM rehearsal](hqc/INVOICE_REHEARSAL.md) runs one provider per kernel,
detects individual outages and restores all services from synthetic backups.
The [deployment record](../deploy/VALIDATION.md) covers separate default-image
Compose, systemd and Kubernetes checks. All local tests used one physical host.

## Provision and use one version

Build with `go build -o citadel-kem .` in this directory. The operator owns the version authority on a durable local Linux filesystem supporting flock, fsync and renameat2. Give the runtime traverse/read access to that authority, and reserve write access to the operator. Restrict traversal of its parent to operators and the runtime. Keep the socket under a supervisor-controlled directory. A trusted administrator provisions the version and delivers its algorithm-bound seed to the runtime through a private credential file. Only the operator and isolated service identity should be able to access that seed. Each new version requires a freshly generated seed.

For a disposable operator-owned setup with an existing PRIVATE directory:

```sh
umask 077
mkdir "$PRIVATE/versions"
( set -C; ./citadel-kem generate xwing > "$PRIVATE/key.cred" )
version=$(./citadel-kem enroll xwing "$PRIVATE/key.cred" "$PRIVATE/versions")
```

The generated credential contains the private key seed. For deployment, use protected credential storage and deliver the seed at runtime, for example with systemd encrypted credentials. Provision access to the authority separately. On a systemd socket unit use ListenStream for the Unix socket, Accept=no, and a socket owner/group and mode permitting the authorized client. The corresponding service runs under a dedicated account with one listener on fd 3. Its command is:

```text
citadel-kem serve ALGORITHM PRIVATE_CREDENTIAL AUTHORITY_DIRECTORY AUTHORIZED_NUMERIC_UID
```

The version ID is the algorithm name, a hyphen and the lowercase SHA-256 digest of the raw public key. Distribute the expected ID through a trusted channel. An authorized client retrieves the raw public key, checks that digest, and passes it to an independent implementation of the named algorithm. It sends the raw KEM ciphertext to the second endpoint to retrieve the 32-byte shared secret. Treat that response as key material.

```sh
curl --fail --unix-socket "$SOCKET" "http://localhost/v1/kem/$version/public-key" -o public.bin
curl --fail --unix-socket "$SOCKET" --data-binary @ciphertext.bin \
  "http://localhost/v1/kem/$version/decapsulate" -o shared-secret.bin
```

An operator disables a version with `citadel-kem disable AUTHORITY_DIRECTORY VERSION_ID`. Disable removes its active marker and synchronizes the directory. Repeating the operation is safe. Retain the version directory as a tombstone. Restoring a stale authority can restore access, so independent retention of current lifecycle state is essential before backup/restore deployment. Give trusted consumers the new version ID when rotating. A previous version continues working until disabled. Access events log the operation, numeric UID, version and result on stderr. Independent log retention and remote user authentication require integration at deployment.

## Reproduce the qualification

The Rust client has a separate locked dependency tree. RustCrypto performs the public-key parsing, encapsulation and authenticated message encryption. The test compares independently obtained secrets, verifies the original binary plaintext, exercises denied calls under a distinct UID and repeats a denial after restarting the service. Test artifacts containing secrets live only in the temporary fixture directory.

```sh
CGO_ENABLED=0 go build -o /tmp/citadel-kem-service .
go test -race -count=3 ./...
cargo build --manifest-path interop/Cargo.toml --locked
sudo python3 interop/check.py /tmp/citadel-kem-service interop/target/debug/citadel-kem-independent-client
```

The executable path for the service must be traversable by the test service UID. Run the test on disposable Linux with curl and util-linux setpriv. To repeat in the Citadel QEMU lab, set BASE_INITRD to its clean BusyBox initrd, BUSYBOX to its matching static executable, and KERNEL to its guest kernel. The base initrd must contain no markers or programs from earlier experiment overlays. Run `bash interop/vm.sh SERVICE CLIENT` with any required QEMU BIOS arguments. The dependency collector accepts the documented static Go service and fails on unexpected loader errors. The VM uses no network.

This service provides local software custody. Production qualification still requires protected provisioning, lifecycle recovery, auditing and verification on the intended hosts. No Google Cloud project is contacted in these tests.

[Experimental HQC provider and dual-custody qualification](hqc/README.md) documents the opt-in HQC-1 v5.1 build, the independent client and the application-layer migration trial.

## Publish a stable public key location for senders

An operator can publish the current recipient key as one atomic JSON file. Create one persistent directory per logical recipient, writable only by its trusted publisher and readable by the intended senders. Run the publisher as a UID authorized to fetch the provider public key. Supply the approved version ID from enrollment through a trusted channel.

```sh
python3 sender_publication.py "$DIRECTORY" "$SOCKET" xwing "$FIRST_VERSION" --expected none
python3 sender_publication.py "$DIRECTORY" "$NEW_SOCKET" xwing "$NEW_VERSION" --expected "$FIRST_VERSION"
```

For each new message, read current.json once, validate the algorithm and the digest-based version against its decoded public_key (standard base64), and retain that version with the ciphertext for routing. Readers must trust the directory or its authenticated distribution channel. Use a local Linux filesystem supporting flock, atomic rename and directory fsync. Concurrent publishers using the same expected version can advance it only once to a different version. After an interrupted acknowledgement, read current.json before retrying. Publication changes the sender's selection. Operators still provision, start and retire provider versions separately, and must account for in-flight messages and offline copies before disabling the old key.
For a single operator command that provisions, starts, verifies, and publishes a software-backed version, see [Resumable recipient provisioning](MANAGED_PROVISIONING.md).

To enroll a customer-owned seed, use [customer key import](CUSTOMER_KEY_IMPORT.md). It supports single-authority custody, a retained witness, and two-signature ciphertext release. The default build accepts X-Wing and ML-KEM seeds. The optional HQC build also accepts HQC-1 v5.1 seeds wrapped with X-Wing HPKE.
