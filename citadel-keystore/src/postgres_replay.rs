//! Transactional replay claims for a local PostgreSQL service.
//!
//! Connections use Unix sockets or loopback only. Each claim has an owner token
//! so a delayed failed operation cannot release a newer claim after expiry.
use crate::replay_store::{ReplayClaim, ReplayError, ReplayStore};
pub use postgres::Transaction as StateTransaction;
use postgres::{config::Host, Client, Config, GenericClient, NoTls};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;

pub struct PostgresReplayStore {
    config: Config,
    namespace: [u8; 32],
    authority: [u8; 16],
    workers: Arc<AtomicUsize>,
}

const MAX_WORKERS: usize = 8;
const OPERATION_TIMEOUT: Duration = Duration::from_secs(8);

struct WorkerPermit(Arc<AtomicUsize>);
impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn failure(message: &str) -> ReplayError {
    ReplayError::new(message)
}

impl PostgresReplayStore {
    /// Open an existing replay schema. Startup never recreates missing history.
    pub fn new(connection: &str, namespace: &str) -> Result<Self, ReplayError> {
        let mut store = Self::configured(connection, namespace)?;
        let namespace = store.namespace;
        store.authority = store.with_client(move |client| {
            Self::validate(client)?;
            let row = client
                .query_opt(
                    "SELECT authority FROM citadel_state.replay_namespaces WHERE namespace=$1",
                    &[&&namespace[..]],
                )
                .map_err(|_| failure("PostgreSQL replay namespace unavailable"))?
                .ok_or_else(|| {
                    failure("PostgreSQL replay namespace must be explicitly initialized")
                })?;
            row.get::<_, Vec<u8>>(0)
                .try_into()
                .map_err(|_| failure("invalid PostgreSQL replay authority identity"))
        })?;
        Ok(store)
    }

    fn configured(connection: &str, namespace: &str) -> Result<Self, ReplayError> {
        if namespace.is_empty() || namespace.len() > 128 {
            return Err(failure(
                "PostgreSQL replay namespace must contain 1 to 128 bytes",
            ));
        }
        let mut config: Config = connection
            .parse()
            .map_err(|_| failure("invalid PostgreSQL replay connection configuration"))?;
        if config.get_hosts().is_empty()
            || config.get_hosts().iter().any(|host| match host {
                Host::Tcp(name) => !name
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()),
                #[cfg(unix)]
                Host::Unix(_) => false,
            })
            || config.get_hostaddrs().iter().any(|ip| !ip.is_loopback())
        {
            return Err(failure(
                "PostgreSQL replay requires a Unix socket or loopback address",
            ));
        }
        config.connect_timeout(Duration::from_secs(3));
        config.tcp_user_timeout(Duration::from_secs(5));
        Ok(Self {
            config,
            namespace: Sha256::digest(namespace.as_bytes()).into(),
            authority: [0; 16],
            workers: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Explicitly initialize the schema in a new database. An existing schema
    /// must be complete and supported, including when this command is retried.
    pub fn initialize(connection: &str, namespace: &str) -> Result<(), ReplayError> {
        let store = Self::configured(connection, namespace)?;
        let namespace = store.namespace;
        store.with_client(move |client| {
            let mut transaction = client.transaction().map_err(|_| failure("PostgreSQL replay migration failed"))?;
            transaction.execute("SELECT pg_advisory_xact_lock(86184004311001)", &[])
                .map_err(|_| failure("PostgreSQL replay migration lock failed"))?;
            let exists: bool = transaction.query_one(
                "SELECT to_regnamespace('citadel_state') IS NOT NULL", &[])
                .map_err(|_| failure("PostgreSQL replay schema lookup failed"))?.get(0);
            if !exists {
                transaction.batch_execute(include_str!("../migrations/001_replay.sql"))
                    .map_err(|_| failure("PostgreSQL replay migration failed"))?;
            }
            Self::validate(&mut transaction)?;
            let mut authority = [0u8; 16];
            OsRng.try_fill_bytes(&mut authority).map_err(|_| failure("replay authority entropy unavailable"))?;
            transaction.execute("INSERT INTO citadel_state.replay_namespaces (namespace,authority) VALUES ($1,$2) ON CONFLICT DO NOTHING",
                                &[&&namespace[..], &&authority[..]])
                .map_err(|_| failure("PostgreSQL replay namespace initialization failed"))?;
            transaction.commit().map_err(|_| failure("PostgreSQL replay migration commit failed"))
        })
    }

    fn validate(client: &mut impl GenericClient) -> Result<(), ReplayError> {
        let row = client.query_one(
            "SELECT version FROM citadel_state.schema_version WHERE component = 'replay'", &[])
            .map_err(|_| failure("PostgreSQL replay schema unavailable; initialize a new deployment explicitly or recover history"))?;
        if row.get::<_, i32>(0) != 1 {
            return Err(failure("unsupported PostgreSQL replay schema version"));
        }
        client.query("SELECT namespace, replay_key, owner, expires_at FROM citadel_state.replay_claims LIMIT 0", &[])
            .map_err(|_| failure("PostgreSQL replay claims unavailable; recover retained history"))?;
        Ok(())
    }

    /// Bind a newly provisioned file store to this authority. Existing local
    /// claims and unbound historical keys require a separately qualified migration.
    pub fn bind_data_directory(&self, directory: &Path) -> Result<(), ReplayError> {
        #[derive(serde::Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Binding {
            version: u32,
            namespace: String,
            authority: String,
        }
        let expected = Binding {
            version: 1,
            namespace: hex::encode(self.namespace),
            authority: hex::encode(self.authority),
        };
        let path = directory.join("postgres-replay-binding.json");
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.len() > 1024 {
                    return Err(failure("invalid PostgreSQL replay local binding"));
                }
                let actual: Binding = serde_json::from_slice(
                    &std::fs::read(&path)
                        .map_err(|_| failure("PostgreSQL replay local binding unavailable"))?,
                )
                .map_err(|_| failure("invalid PostgreSQL replay local binding"))?;
                if actual.version != expected.version
                    || actual.namespace != expected.namespace
                    || actual.authority != expected.authority
                {
                    return Err(failure(
                        "PostgreSQL replay deployment identity differs from retained local binding",
                    ));
                }
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(failure("PostgreSQL replay local binding unavailable")),
        }
        let existing_keys = std::fs::read_dir(directory.join("keys"))
            .map_err(|_| failure("PostgreSQL replay cannot inspect existing keys"))?
            .try_fold(false, |found, item| {
                item.map(|entry| {
                    found
                        || entry
                            .path()
                            .extension()
                            .is_some_and(|value| value == "json")
                })
            })
            .map_err(|_| failure("PostgreSQL replay cannot inspect existing keys"))?;
        if existing_keys
            || directory
                .join("replay.json")
                .try_exists()
                .map_err(|_| failure("PostgreSQL replay cannot inspect previous replay store"))?
        {
            return Err(failure(
                "PostgreSQL replay cannot enroll an existing unbound file deployment",
            ));
        }
        let bytes =
            serde_json::to_vec(&expected).map_err(|_| failure("cannot encode replay binding"))?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|_| failure("cannot create replay binding"))?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| failure("cannot persist replay binding"))?;
        #[cfg(unix)]
        std::fs::File::open(directory)
            .and_then(|parent| parent.sync_all())
            .map_err(|_| failure("cannot persist replay binding directory"))?;
        Ok(())
    }

    pub fn from_env() -> Result<Self, ReplayError> {
        let connection = std::env::var("CITADEL_POSTGRES_URL")
            .map_err(|_| failure("CITADEL_POSTGRES_URL is required"))?;
        let namespace = std::env::var("CITADEL_POSTGRES_REPLAY_NAMESPACE")
            .map_err(|_| failure("CITADEL_POSTGRES_REPLAY_NAMESPACE is required"))?;
        Self::new(&connection, &namespace)
    }

    fn validate_authority(
        namespace: &[u8; 32],
        authority: &[u8; 16],
        client: &mut impl GenericClient,
    ) -> Result<(), ReplayError> {
        Self::validate(client)?;
        let row = client
            .query_opt(
                "SELECT authority FROM citadel_state.replay_namespaces WHERE namespace=$1",
                &[&&namespace[..]],
            )
            .map_err(|_| failure("PostgreSQL replay namespace unavailable"))?
            .ok_or_else(|| failure("PostgreSQL replay namespace unavailable"))?;
        if row.get::<_, Vec<u8>>(0) != authority {
            return Err(failure("PostgreSQL replay authority identity changed"));
        }
        Ok(())
    }

    pub fn active_workers(&self) -> usize {
        self.workers.load(Ordering::Acquire)
    }

    /// Execute state changes under the same database authority and bounded
    /// worker contract as replay. The operation's value is returned after commit.
    pub fn state_transaction<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut postgres::Transaction<'_>) -> Result<T, ReplayError>
            + Send
            + 'static,
    ) -> Result<T, ReplayError> {
        let namespace = self.namespace;
        let authority = self.authority;
        self.with_client(move |client| {
            let mut transaction = client
                .transaction()
                .map_err(|_| failure("PostgreSQL state transaction unavailable"))?;
            Self::validate_authority(&namespace, &authority, &mut transaction)?;
            let value = operation(&mut transaction)?;
            transaction
                .commit()
                .map_err(|_| failure("PostgreSQL state transaction commit unavailable"))?;
            Ok(value)
        })
    }

    /// Public deployment identity, suitable for binding metadata components.
    pub fn state_identity(&self) -> (String, String) {
        (hex::encode(self.namespace), hex::encode(self.authority))
    }

    // A bounded worker also supports callers already inside a Tokio runtime.
    // A suspended database may outlive the caller deadline. Its late result is
    // discarded, while its worker permit stays held until the operation exits.
    fn with_client<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Client) -> Result<T, ReplayError> + Send + 'static,
    ) -> Result<T, ReplayError> {
        self.workers
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < MAX_WORKERS).then_some(active + 1)
            })
            .map_err(|_| failure("PostgreSQL replay worker capacity unavailable"))?;
        let permit = WorkerPermit(Arc::clone(&self.workers));
        let config = self.config.clone();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::Builder::new().name("citadel-postgres".into()).spawn(move || {
            let _permit = permit;
            let result = (|| {
                let mut client = config.connect(NoTls)
                    .map_err(|_| failure("PostgreSQL replay connection unavailable"))?;
                client.batch_execute("SET statement_timeout = '3s'; SET lock_timeout = '2s'; SET synchronous_commit = on;")
                    .map_err(|_| failure("PostgreSQL replay session unavailable"))?;
                operation(&mut client)
            })();
            let _ = sender.send(result);
        }).map_err(|_| failure("PostgreSQL replay worker could not start"))?;
        receiver
            .recv_timeout(OPERATION_TIMEOUT)
            .map_err(|_| failure("PostgreSQL replay operation deadline exceeded"))?
    }
}

impl ReplayStore for PostgresReplayStore {
    fn claim(&self, key: &[u8], ttl: Duration) -> Result<bool, ReplayError> {
        self.claim_owned(key, ttl).map(|claim| claim.is_some())
    }

    fn release(&self, _key: &[u8]) -> Result<(), ReplayError> {
        Err(failure(
            "PostgreSQL replay release requires the ownership receipt",
        ))
    }

    fn claim_owned(&self, key: &[u8], ttl: Duration) -> Result<Option<ReplayClaim>, ReplayError> {
        if key.len() != 32 || ttl.is_zero() || ttl > Duration::from_secs(86400 * 30) {
            return Err(failure("invalid PostgreSQL replay key or TTL"));
        }
        let mut owner = [0; 16];
        OsRng
            .try_fill_bytes(&mut owner)
            .map_err(|_| failure("replay ownership entropy unavailable"))?;
        let seconds = ttl.as_secs_f64();
        let namespace = self.namespace;
        let authority = self.authority;
        let key = key.to_vec();
        self.with_client(move |client| {
            let mut transaction = client
                .transaction()
                .map_err(|_| failure("PostgreSQL replay transaction unavailable"))?;
            Self::validate_authority(&namespace, &authority, &mut transaction)?;
            transaction
                .execute(
                    "DELETE FROM citadel_state.replay_claims
                 WHERE namespace=$1 AND expires_at <= clock_timestamp() AND replay_key IN
                 (SELECT replay_key FROM citadel_state.replay_claims
                  WHERE namespace=$1 AND expires_at <= clock_timestamp() LIMIT 128)",
                    &[&&namespace[..]],
                )
                .map_err(|_| failure("PostgreSQL replay expiry cleanup unavailable"))?;
            let rows = transaction.execute(
                "INSERT INTO citadel_state.replay_claims (namespace, replay_key, owner, expires_at)
                 VALUES ($1, $2, $3, clock_timestamp() + $4 * interval '1 second')
                 ON CONFLICT (namespace, replay_key) DO UPDATE
                 SET owner = EXCLUDED.owner, expires_at = EXCLUDED.expires_at
                 WHERE citadel_state.replay_claims.expires_at <= clock_timestamp()",
                &[&&namespace[..], &&key[..], &&owner[..], &seconds])
                .map_err(|_| failure("PostgreSQL replay claim unavailable"))?;
            transaction
                .commit()
                .map_err(|_| failure("PostgreSQL replay claim commit unavailable"))?;
            Ok((rows == 1).then_some(ReplayClaim { owner: Some(owner) }))
        })
    }

    fn release_owned(&self, key: &[u8], claim: &ReplayClaim) -> Result<(), ReplayError> {
        let owner = claim
            .owner
            .ok_or_else(|| failure("PostgreSQL replay ownership receipt missing"))?;
        let namespace = self.namespace;
        let authority = self.authority;
        let key = key.to_vec();
        self.with_client(move |client| {
            Self::validate_authority(&namespace, &authority, client)?;
            client.execute("DELETE FROM citadel_state.replay_claims WHERE namespace=$1 AND replay_key=$2 AND owner=$3",
                &[&&namespace[..], &&key[..], &&owner[..]])
                .map_err(|_| failure("PostgreSQL replay release unavailable"))?;
            Ok(())
        })
    }

    fn backend_name(&self) -> &'static str {
        "postgres"
    }
}
