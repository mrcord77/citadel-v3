# Citadel quick start

Citadel manages a key hierarchy, application credentials and encrypted records. The default Rust API supports the A3 and A4 envelope suites. The experimental Linux HQC feature adds a separate provider path with X-Wing and HQC custody. Choose that path explicitly when building and provisioning providers.

## Build and run locally

Use the Rust toolchain in the repository CI and a Linux or Windows build environment with its native compiler dependencies.

```bash
cargo build --locked -p citadel-api -p citadel-cli --release
```

For a disposable development instance on loopback, generate a temporary client credential and seed the demo hierarchy.

```bash
export CITADEL_API_KEY=$(openssl rand -hex 32)
CITADEL_ENV=development \
CITADEL_ALLOW_PLAINTEXT_KEYS=1 \
CITADEL_SEED_DEMO=true \
cargo run --locked -p citadel-api --bin citadel-api
```

Development mode permits plaintext key material and memory replay. Keep its data separate from retained application records. The root Docker Compose file also provides development defaults, including a demonstration credential.

```bash
docker compose up --build -d
curl --fail http://127.0.0.1:8443/health
```

The health response includes service status and compiled crypto backend. With independent revocation history configured it also checks that history. Provider reachability and the ability to decrypt a particular record have their own checks.

## Retained data on one Linux host

The local-pilot profile reads its root wrapping key from a private file. Generate it once, back it up separately and retain the same file through later restarts.

```bash
install -d -m 0700 "$HOME/.local/share/citadel-custody"
cargo run --locked -p citadel-keystore --bin citadel-root-key -- \
  init "$HOME/.local/share/citadel-custody/root.key"

export CITADEL_PROFILE=local-pilot
export CITADEL_ROOT_KEY_FILE="$HOME/.local/share/citadel-custody/root.key"
export CITADEL_ENV=pilot
export CITADEL_REPLAY_STORE=file
export CITADEL_DATA_DIR="$HOME/.local/share/citadel-data"
unset CITADEL_MASTER_KEY CITADEL_API_KEY CITADEL_ALLOW_PLAINTEXT_KEYS CITADEL_ALLOW_FLAT_DEKS

cargo run --locked -p citadel-api --bin hash-apikey -- --generate
# Save the KEY value in your client credential store.
# Set CITADEL_API_KEY_HASH to the HASH value printed by that command.
cargo run --locked -p citadel-api --bin citadel-api
```

Set the hash before starting the API. Keep the root file on a Linux filesystem with its required owner-only permissions. The file remains exportable, and service/root access can read it. [Root custody and recovery](citadel-keystore/ROOT_CUSTODY_SCOPE.md)

## Containers and Redis

The Dockerfile builds a Redis-capable API. Provision `CITADEL_MASTER_KEY` and `CITADEL_API_KEY_HASH` once using the procedure in the deployment guide, then build and start the production Compose project.

```bash
docker compose -f deploy/docker/docker-compose.yml up --build -d
docker compose -f deploy/docker/docker-compose.yml exec citadel citadel doctor
```

The API binds to loopback port 8443. The template retains application and Redis data in separate volumes. Keep one API writer per key/audit data volume. The container default build uses RustCrypto; HQC-enabled remote providers require the separate Linux feature build and enrollment. [Deployment instructions](DEPLOYMENT.md)

## Check actual application behavior

`bash scripts/smoke-test.sh --dev` exercises a small local smoke scenario. Its receipt records only those assertions. For a retained invoice, require an authorized reader to recover the exact submitted bytes, deny unrelated credentials and verify the same result after restart.

The [invoice rehearsal](citadel-kem/hqc/INVOICE_REHEARSAL.md) exercises project migration, provider outages, revoked credentials and complete service restore. The [deployment results](deploy/VALIDATION.md) describe the local Compose, systemd, Kubernetes and Windows checks.

For application integration, use the [integration guide](INTEGRATION_GUIDE.md). For upgrades and old records, use the [migration guide](MIGRATION.md). The [validation matrix](VALIDATION_MATRIX.md) and [timing record](TIMING.md) identify remaining limits.
