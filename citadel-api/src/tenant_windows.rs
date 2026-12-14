//! Explicit fixed-window request budgets shared by replicas through PostgreSQL.
//! Membership is operator configuration. Only authenticated requests can charge it.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg_attr(not(any(feature = "postgres-backend", test)), allow(dead_code))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Tenant {
    tenant: String,
    window_seconds: i64,
    max_requests: i64,
    credentials: BTreeSet<String>,
}

pub(super) struct TenantWindows {
    #[cfg(feature = "postgres-backend")]
    database: Option<postgres::Database>,
}

#[cfg_attr(not(feature = "postgres-backend"), allow(dead_code))]
pub(super) enum Denied {
    Unassigned,
    Exhausted,
    Unavailable,
}

fn configured_json() -> Result<Option<String>, &'static str> {
    match std::env::var("CITADEL_TENANT_WINDOWS_JSON") {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err("invalid tenant window configuration encoding"),
    }
}

#[cfg_attr(not(any(feature = "postgres-backend", test)), allow(dead_code))]
fn parse(json: &str) -> Result<BTreeMap<String, Tenant>, &'static str> {
    if json.len() > 65536 {
        return Err("tenant window configuration exceeds 65536 bytes");
    }
    let tenants: Vec<Tenant> =
        serde_json::from_str(json).map_err(|_| "invalid tenant window configuration")?;
    if tenants.is_empty() || tenants.len() > 256 {
        return Err("configure 1 to 256 tenant window budgets");
    }
    let mut result = BTreeMap::new();
    let mut credentials = BTreeSet::new();
    for tenant in tenants {
        if tenant.tenant.is_empty()
            || tenant.tenant.len() > 128
            || !tenant
                .tenant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !(1..=86400).contains(&tenant.window_seconds)
            || !(1..=1_000_000_000).contains(&tenant.max_requests)
            || tenant.credentials.is_empty()
            || tenant.credentials.iter().any(|id| {
                !id.starts_with("ck_")
                    || !(4..=128).contains(&id.len())
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    || !credentials.insert(id.clone())
            })
            || credentials.len() > 4096
            || result.insert(tenant.tenant.clone(), tenant).is_some()
        {
            return Err("invalid or overlapping tenant window budgets");
        }
    }
    Ok(result)
}

impl TenantWindows {
    pub(super) fn configured(directory: &str) -> Result<Self, String> {
        let json = configured_json()?;
        let binding = std::path::Path::new(directory).join("tenant-windows.binding.json");
        let enrolled = match std::fs::symlink_metadata(binding) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err("tenant window binding unavailable".into()),
        };
        if json.is_none() && enrolled {
            return Err("enrolled store requires shared tenant window configuration".into());
        }
        #[cfg(feature = "postgres-backend")]
        return Ok(Self {
            database: json
                .map(|json| postgres::Database::open(&json))
                .transpose()?,
        });
        #[cfg(not(feature = "postgres-backend"))]
        {
            if json.is_some() {
                return Err("tenant windows require postgres-backend".into());
            }
            Ok(Self {})
        }
    }

    pub(super) fn charge(&self, credential: &str) -> Result<(), Denied> {
        #[cfg(feature = "postgres-backend")]
        if let Some(database) = &self.database {
            return database.charge(credential);
        }
        let _ = credential;
        Ok(())
    }
}

#[cfg(feature = "postgres-backend")]
fn binding_path() -> Result<std::path::PathBuf, String> {
    let root = std::env::var("CITADEL_DATA_DIR").map_err(|_| "CITADEL_DATA_DIR is required")?;
    Ok(std::path::Path::new(&root).join("tenant-windows.binding.json"))
}

#[cfg(feature = "postgres-backend")]
pub(super) fn initialize() -> Result<(), String> {
    let json = configured_json()?.ok_or("CITADEL_TENANT_WINDOWS_JSON is required")?;
    let path = binding_path()?;
    let _lease = citadel_keystore::storage::acquire_store_writer(
        path.parent().ok_or("missing data directory")?,
    )?;
    postgres::Database::initialize(&json)
}

#[cfg(feature = "postgres-backend")]
mod postgres {
    use super::*;
    use citadel_keystore::postgres_replay::{PostgresReplayStore, StateTransaction};
    use citadel_keystore::ReplayError;
    use sha2::{Digest, Sha256};

    pub(super) struct Database {
        connection: PostgresReplayStore,
        namespace: Vec<u8>,
        digest: Vec<u8>,
        by_credential: BTreeMap<String, std::sync::Arc<Tenant>>,
    }

    const SCHEMA: &str = r#"
        CREATE TABLE IF NOT EXISTS citadel_state.tenant_window_schema (
            singleton boolean PRIMARY KEY CHECK(singleton),
            version integer NOT NULL
        );
        INSERT INTO citadel_state.tenant_window_schema VALUES(true,1) ON CONFLICT DO NOTHING;
        CREATE TABLE IF NOT EXISTS citadel_state.tenant_window_authorities (
            namespace bytea PRIMARY KEY,
            digest bytea NOT NULL CHECK(octet_length(digest)=32)
        );
        CREATE TABLE IF NOT EXISTS citadel_state.tenant_windows (
            namespace bytea NOT NULL REFERENCES citadel_state.tenant_window_authorities(namespace),
            tenant text NOT NULL,
            window_seconds bigint NOT NULL CHECK(window_seconds BETWEEN 1 AND 86400),
            max_requests bigint NOT NULL CHECK(max_requests BETWEEN 1 AND 1000000000),
            window_id bigint NOT NULL,
            used bigint NOT NULL CHECK(used>=0 AND used<=max_requests),
            PRIMARY KEY(namespace,tenant)
        );
    "#;

    fn failure() -> ReplayError {
        ReplayError::new("shared tenant window authority unavailable")
    }

    impl Database {
        fn configuration(json: &str) -> Result<(Self, BTreeMap<String, Tenant>), String> {
            if std::env::var("CITADEL_REPLAY_STORE").as_deref() != Ok("postgres") {
                return Err("tenant windows require PostgreSQL replay".into());
            }
            let tenants = parse(json)?;
            let digest = Sha256::digest(
                serde_json::to_vec(&tenants).map_err(|_| "configuration serialization failed")?,
            )
            .to_vec();
            let connection = PostgresReplayStore::from_env().map_err(|e| e.to_string())?;
            let namespace =
                hex::decode(connection.state_identity().0).map_err(|_| "invalid namespace")?;
            let by_credential = tenants
                .values()
                .flat_map(|tenant| {
                    let budget = std::sync::Arc::new(tenant.clone());
                    tenant
                        .credentials
                        .iter()
                        .map(move |id| (id.clone(), budget.clone()))
                })
                .collect();
            Ok((
                Self {
                    connection,
                    namespace,
                    digest,
                    by_credential,
                },
                tenants,
            ))
        }

        pub(super) fn open(json: &str) -> Result<Self, String> {
            let (database, _) = Self::configuration(json)?;
            database.binding(false)?;
            let namespace = database.namespace.clone();
            let digest = database.digest.clone();
            database
                .connection
                .state_transaction(move |tx| validate(tx, &namespace, &digest))
                .map_err(|e| e.to_string())?;
            Ok(database)
        }

        pub(super) fn initialize(json: &str) -> Result<(), String> {
            let (database, tenants) = Self::configuration(json)?;
            let namespace = database.namespace;
            let digest = database.digest;
            database.connection.state_transaction(move |tx| {
                tx.execute("SELECT pg_advisory_xact_lock(86184004311014)",&[]).map_err(|_|failure())?;
                tx.batch_execute(SCHEMA).map_err(|_| failure())?;
                let inserted = tx.execute("INSERT INTO citadel_state.tenant_window_authorities(namespace,digest) VALUES($1,$2) ON CONFLICT DO NOTHING", &[&&namespace[..],&&digest[..]]).map_err(|_|failure())?;
                validate(tx,&namespace,&digest)?;
                for tenant in tenants.values() {
                    if inserted == 1 {
                        tx.execute(
                            "INSERT INTO citadel_state.tenant_windows(namespace,tenant,window_seconds,max_requests,window_id,used) VALUES($1,$2,$3,$4,-1,0) ON CONFLICT DO NOTHING",
                            &[&&namespace[..], &tenant.tenant, &tenant.window_seconds, &tenant.max_requests],
                        ).map_err(|_| failure())?;
                    }
                    let row = tx.query_one(
                        "SELECT window_seconds,max_requests FROM citadel_state.tenant_windows WHERE namespace=$1 AND tenant=$2",
                        &[&&namespace[..], &tenant.tenant],
                    ).map_err(|_| failure())?;
                    if row.get::<_, i64>(0) != tenant.window_seconds || row.get::<_, i64>(1) != tenant.max_requests {
                        return Err(failure());
                    }
                }
                let count:i64=tx.query_one("SELECT count(*) FROM citadel_state.tenant_windows WHERE namespace=$1",&[&&namespace[..]]).map_err(|_|failure())?.get(0);
                if count!=tenants.len() as i64 {return Err(failure());}
                Ok(())
            }).map_err(|e|e.to_string())?;
            let (database, _) = Self::configuration(json)?;
            database.binding(true)
        }

        fn binding(&self, initialize: bool) -> Result<(), String> {
            use std::io::Write;
            let path = binding_path()?;
            let identity = serde_json::json!({
                "version": 1,
                "namespace": hex::encode(&self.namespace),
                "authority": self.connection.state_identity().1,
                "configuration_digest": hex::encode(&self.digest),
            });
            let payload = serde_json::to_vec(&identity).map_err(|_| "invalid binding")?;
            if initialize {
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                match options.open(&path) {
                    Ok(mut file) => {
                        file.write_all(&payload).map_err(|e| e.to_string())?;
                        file.sync_all().map_err(|e| e.to_string())?;
                        #[cfg(unix)]
                        std::fs::File::open(path.parent().ok_or("missing data directory")?)
                            .and_then(|directory| directory.sync_all())
                            .map_err(|e| e.to_string())?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|_| "tenant windows require explicit replica enrollment")?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() > 1024
                || std::fs::read(&path).map_err(|_| "binding unreadable")? != payload
            {
                return Err("tenant window binding differs".into());
            }
            Ok(())
        }

        pub(super) fn charge(&self, credential: &str) -> Result<(), Denied> {
            let tenant = self
                .by_credential
                .get(credential)
                .ok_or(Denied::Unassigned)?
                .clone();
            let namespace = self.namespace.clone();
            let digest = self.digest.clone();
            let admitted = self.connection.state_transaction(move |tx| {
                validate(tx,&namespace,&digest)?;
                // Lock before reading database time so a waiter cannot charge an expired window.
                let row=tx.query_opt("SELECT window_seconds,max_requests,window_id,used FROM citadel_state.tenant_windows WHERE namespace=$1 AND tenant=$2 FOR UPDATE", &[&&namespace[..],&tenant.tenant]).map_err(|_|failure())?.ok_or_else(failure)?;
                let (seconds,limit,previous,used):(i64,i64,i64,i64)=(row.get(0),row.get(1),row.get(2),row.get(3));
                if seconds!=tenant.window_seconds || limit!=tenant.max_requests || used<0 || used>limit {return Err(failure());}
                let now:i64=tx.query_one("SELECT floor(extract(epoch FROM clock_timestamp())/$1::bigint)::bigint",&[&seconds]).map_err(|_|failure())?.get(0);
                if now<previous {return Err(failure());}
                let current=if now==previous {used} else {0};
                if current>=limit {return Ok(false);}
                tx.execute("UPDATE citadel_state.tenant_windows SET window_id=$3,used=$4 WHERE namespace=$1 AND tenant=$2", &[&&namespace[..],&tenant.tenant,&now,&(current+1)]).map_err(|_|failure())?;
                Ok(true)
            }).map_err(|_|Denied::Unavailable)?;
            if admitted {
                Ok(())
            } else {
                Err(Denied::Exhausted)
            }
        }
    }

    fn validate(
        tx: &mut StateTransaction<'_>,
        namespace: &[u8],
        digest: &[u8],
    ) -> Result<(), ReplayError> {
        let version: i32 = tx
            .query_one(
                "SELECT version FROM citadel_state.tenant_window_schema WHERE singleton=true",
                &[],
            )
            .map_err(|_| failure())?
            .get(0);
        let actual: Vec<u8> = tx
            .query_opt(
                "SELECT digest FROM citadel_state.tenant_window_authorities WHERE namespace=$1",
                &[&namespace],
            )
            .map_err(|_| failure())?
            .ok_or_else(failure)?
            .get(0);
        if version != 1 || actual != digest {
            return Err(failure());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_overlapping_or_unbounded_membership_and_invalid_budgets() {
        for json in [
            "[]",
            r#"[{"tenant":"a","window_seconds":0,"max_requests":1,"credentials":["ck_a"]}]"#,
            r#"[{"tenant":"a","window_seconds":1,"max_requests":0,"credentials":["ck_a"]}]"#,
            r#"[{"tenant":"a","window_seconds":1,"max_requests":1,"credentials":["ck_a"]},{"tenant":"b","window_seconds":1,"max_requests":1,"credentials":["ck_a"]}]"#,
        ] {
            assert!(parse(json).is_err());
        }
        assert!(parse(
            r#"[{"tenant":"a","window_seconds":60,"max_requests":10,"credentials":["ck_a"]}]"#
        )
        .is_ok());
    }
}
