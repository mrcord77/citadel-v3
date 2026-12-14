//! Opt-in shared credential authority. Native keys remain in their selected store.
use super::*;
use citadel_keystore::postgres_replay::{PostgresReplayStore, StateTransaction};
use citadel_keystore::ReplayError;
use std::path::{Path as FsPath, PathBuf};
use std::sync::OnceLock;

#[path = "credential_checkpoint.rs"]
mod checkpoint;
#[derive(Serialize)]
struct Snapshot {
    generation: i64,
    store: ApiKeyStore,
}
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_KEYS: usize = 10_000;
static DATABASE: OnceLock<Result<Arc<Database>, String>> = OnceLock::new();
struct Database {
    connection: PostgresReplayStore,
    namespace: Vec<u8>,
    deployment: String,
    marker: serde_json::Value,
    checkpoint: checkpoint::Checkpoint,
}
fn failure() -> ReplayError {
    ReplayError::new("transactional credential authority unavailable")
}
fn unavailable() -> std::io::Error {
    std::io::Error::other("transactional credential authority unavailable")
}
fn database() -> Result<Arc<Database>, String> {
    DATABASE.get_or_init(|| {
        if std::env::var("CITADEL_REPLAY_STORE").as_deref()!=Ok("postgres") {return Err("transactional credentials require PostgreSQL replay".into());}
        let checkpoint=checkpoint::Checkpoint::configured()?.ok_or("transactional credentials require a retained checkpoint")?;
        let connection=PostgresReplayStore::from_env().map_err(|e|e.to_string())?;
        let (namespace,authority)=connection.state_identity();
        let history=citadel_keystore::revocations::Revocations::configured()
            .map_err(|_|"credential retained authority unavailable")?
            .ok_or("transactional credentials require retained revocation authority")?;
        let deployment=history.deployment().map_err(|_|"credential retained enrollment unavailable")?;
        let marker=serde_json::json!({"backend":"postgres-credentials","version":1,"namespace":namespace,"authority":authority,"deployment":deployment,"checkpoint_path":checkpoint.path()});
        Ok(Arc::new(Database{connection,namespace:hex::decode(namespace).map_err(|_|"invalid namespace")?,deployment,marker,checkpoint}))
    }).clone()
}
fn validate(store: &ApiKeyStore) -> Result<(), ReplayError> {
    if store.keys.len() > MAX_KEYS
        || store.keys.iter().any(|key| {
            (key.allowed_domains.is_none() && !key.scopes.contains(&Scope::Admin))
                || !key.conditions_supported()
        })
    {
        return Err(failure());
    }
    let mut ids = std::collections::HashSet::new();
    if store.keys.iter().any(|key| !ids.insert(&key.id)) {
        return Err(failure());
    }
    Ok(())
}
fn payload(store: &ApiKeyStore) -> Result<Vec<u8>, ReplayError> {
    validate(store)?;
    let bytes = serde_json::to_vec(store).map_err(|_| failure())?;
    if bytes.len() > MAX_BYTES {
        return Err(failure());
    }
    Ok(bytes)
}
fn schema(tx: &mut StateTransaction<'_>) -> Result<(), ReplayError> {
    let version: i32 = tx
        .query_one(
            "SELECT version FROM citadel_state.credential_schema WHERE singleton=true",
            &[],
        )
        .map_err(|_| failure())?
        .get(0);
    if version != 1 {
        return Err(failure());
    }
    tx.query("SELECT namespace,revision,payload,seed_digest,deployment,checkpoint_id FROM citadel_state.credential_authorities LIMIT 0",&[]).map_err(|_|failure())?;
    Ok(())
}
fn read_locked(
    tx: &mut StateTransaction<'_>,
    db: &Database,
    lock: bool,
) -> Result<(i64, ApiKeyStore, String), ReplayError> {
    schema(tx)?;
    let sql = if lock {
        "SELECT revision,payload,deployment,checkpoint_id FROM citadel_state.credential_authorities WHERE namespace=$1 FOR UPDATE"
    } else {
        "SELECT revision,payload,deployment,checkpoint_id FROM citadel_state.credential_authorities WHERE namespace=$1"
    };
    let row = tx
        .query_opt(sql, &[&&db.namespace[..]])
        .map_err(|_| failure())?
        .ok_or_else(failure)?;
    let revision: i64 = row.get(0);
    let bytes: Vec<u8> = row.get(1);
    let deployment: String = row.get(2);
    if revision < 0 || bytes.len() > MAX_BYTES || deployment != db.deployment {
        return Err(failure());
    }
    let store: ApiKeyStore = serde_json::from_slice(&bytes).map_err(|_| failure())?;
    validate(&store)?;
    Ok((revision, store, row.get(3)))
}
fn binding(db: &Database, path: &str) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 {
        return Err(std::io::Error::other(
            "credential binding file type/size invalid",
        ));
    }
    let actual: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)
        .map_err(|_| std::io::Error::other("credential binding JSON malformed"))?;
    if actual != db.marker {
        return Err(std::io::Error::other("credential binding identity differs"));
    }
    Ok(())
}
pub(super) fn read(path: &str) -> std::io::Result<ApiKeyStore> {
    let db = database().map_err(|_| unavailable())?;
    binding(&db, path)?;
    let connection = Arc::clone(&db);
    connection
        .transaction(move |tx| read_locked(tx, &db, false).map(|(_, store, _)| store))
        .map_err(|_| unavailable())
}
pub(super) async fn update(
    path: String,
    authority: CredentialRevocations,
    edit: impl FnOnce(&mut ApiKeyStore) -> Result<(), Box<Response>> + Send + 'static,
) -> Result<(), Response> {
    let db = database().map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    binding(&db, &path).map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    // Keep the same bounded shared worker budget for every credential operation.
    tokio::task::spawn_blocking(move || {
        let connection=Arc::clone(&db);
        connection.transaction(move |tx| {
            let (revision,store,_)=read_locked(tx,&db,true)?;
            let mut current=ApiKeyStore::apply_constraints(store,&authority).map_err(|_|failure())?;
            if let Err(response)=edit(&mut current) {return Ok(Err(response));}
            let bytes=payload(&current)?;
            let next=revision.checked_add(1).ok_or_else(failure)?;
            let changed=tx.execute("UPDATE citadel_state.credential_authorities SET revision=$2,payload=$3 WHERE namespace=$1 AND revision=$4",&[&&db.namespace[..],&next,&bytes,&revision]).map_err(|_|failure())?;
            if changed!=1 {return Err(failure());}
            Ok(Ok(()))
        }).map_err(|_|StatusCode::SERVICE_UNAVAILABLE.into_response())?
            .map_err(|response|*response)
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE.into_response())?
}
pub(super) fn initialize(seed: &FsPath, path: &str) -> Result<(), String> {
    use std::io::Write;
    let db = database()?;
    let metadata = std::fs::symlink_metadata(seed).map_err(|_| "credential seed unavailable")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > MAX_BYTES as u64
    {
        return Err("invalid credential seed".into());
    }
    let seed: ApiKeyStore =
        serde_json::from_slice(&std::fs::read(seed).map_err(|_| "credential seed unavailable")?)
            .map_err(|_| "invalid credential seed")?;
    validate(&seed).map_err(|_| "invalid credential seed")?;
    if !seed.keys.iter().any(|key| {
        key.allowed_domains.is_none()
            && key.scopes.contains(&Scope::Admin)
            && key.usable_at(jiff::Timestamp::now())
    }) {
        return Err("seed requires a currently usable global admin".into());
    }
    let bytes = payload(&seed).map_err(|_| "invalid credential seed")?;
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(&bytes).to_vec();
    let connection = Arc::clone(&db);
    let enroll = Arc::clone(&db);
    let mut locked = db.checkpoint.lock(true).map_err(|e| e.to_string())?;
    connection.connection.state_transaction(move |tx| {
        tx.execute("SELECT pg_advisory_xact_lock(86184004311003)",&[]).map_err(|_|failure())?;
        let exists:bool=tx.query_one("SELECT to_regclass('citadel_state.credential_schema') IS NOT NULL",&[]).map_err(|_|failure())?.get(0);
        if !exists {
            let partial:bool=tx.query_one("SELECT to_regclass('citadel_state.credential_authorities') IS NOT NULL",&[]).map_err(|_|failure())?.get(0);
            if partial {return Err(failure());}
            tx.batch_execute("CREATE TABLE citadel_state.credential_schema(singleton boolean PRIMARY KEY CHECK(singleton),version integer NOT NULL); INSERT INTO citadel_state.credential_schema VALUES(true,1); CREATE TABLE citadel_state.credential_authorities(namespace bytea PRIMARY KEY,revision bigint NOT NULL CHECK(revision>=0),payload bytea NOT NULL CHECK(octet_length(payload)<=16777216),seed_digest bytea NOT NULL CHECK(octet_length(seed_digest)=32),deployment text NOT NULL,checkpoint_id text NOT NULL)").map_err(|_|failure())?;
        }
        schema(tx)?;
        let row=tx.query_opt("SELECT seed_digest,deployment FROM citadel_state.credential_authorities WHERE namespace=$1 FOR UPDATE",&[&&enroll.namespace[..]]).map_err(|_|failure())?;
        if let Some(row)=row {
            if row.get::<_,Vec<u8>>(0)!=digest || row.get::<_,String>(1)!=enroll.deployment {return Err(failure());}
        } else {
            tx.execute("INSERT INTO citadel_state.credential_authorities(namespace,revision,payload,seed_digest,deployment,checkpoint_id) VALUES($1,0,$2,$3,$4,'')",&[&&enroll.namespace[..],&bytes,&digest,&enroll.deployment]).map_err(|_|failure())?;
        }
        let (generation,store,expected)=read_locked(tx,&enroll,false)?;
        let snapshot=Snapshot{generation,store};
        let id=locked.enroll(&enroll.connection.state_identity(),if expected.is_empty(){None}else{Some(expected.as_str())},&snapshot)?;
        tx.execute("UPDATE citadel_state.credential_authorities SET checkpoint_id=$2 WHERE namespace=$1",&[&&enroll.namespace[..],&id]).map_err(|_|failure())?;
        Ok(locked)
    }).map_err(|e|e.to_string())?;
    // Publication never overwrites a historical credential file or another binding.
    let _guard =
        ApiKeyStore::writer_lock(path).map_err(|_| "credential binding lock unavailable")?;
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return binding(&db, path)
                .map_err(|_| "existing credential path is not this enrollment".into())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("credential binding unavailable".into()),
    }
    let temporary = format!("{path}.{}.tmp", new_request_id());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|_| "credential binding publication unavailable")?;
    let marker =
        serde_json::to_vec(&db.marker).map_err(|_| "credential binding encoding failed")?;
    file.write_all(&marker)
        .and_then(|_| file.sync_all())
        .map_err(|_| "credential binding synchronization unavailable")?;
    drop(file);
    std::fs::rename(&temporary, path).map_err(|_| "credential binding publication unavailable")?;
    #[cfg(unix)]
    std::fs::File::open(FsPath::new(path).parent().unwrap_or(FsPath::new(".")))
        .and_then(|directory| directory.sync_all())
        .map_err(|_| "credential binding directory synchronization unavailable")?;
    binding(&db, path).map_err(|e| format!("credential binding validation failed: {e}"))
}

impl Database {
    fn transaction<T: Send + 'static>(
        self: &Arc<Self>,
        operation: impl FnOnce(&mut StateTransaction<'_>) -> Result<T, ReplayError> + Send + 'static,
    ) -> Result<T, ReplayError> {
        let db = Arc::clone(self);
        let locked = self.checkpoint.lock(false)?;
        let (value, snapshot, mut locked) = self.connection.state_transaction(move |tx| {
            let (generation, store, expected) = read_locked(tx, &db, true)?;
            locked.check(
                &db.connection.state_identity(),
                Some(&expected),
                &Snapshot { generation, store },
            )?;
            let value = operation(tx)?;
            let (generation, store, _) = read_locked(tx, &db, false)?;
            Ok((value, Snapshot { generation, store }, locked))
        })?;
        locked.advance(&snapshot)?;
        Ok(value)
    }
}
fn persist(path: &FsPath, bytes: &[u8]) -> std::io::Result<()> {
    persist_with(path, bytes, |temporary, target| {
        std::fs::rename(temporary, target)
    })
}

fn persist_with(
    path: &FsPath,
    bytes: &[u8],
    publish: impl FnOnce(&FsPath, &FsPath) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    let temporary = path.with_extension(format!("{}.tmp", new_request_id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if let Err(error) = publish(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    #[cfg(unix)]
    std::fs::File::open(path.parent().unwrap_or(FsPath::new(".")))?.sync_all()?;
    Ok(())
}

fn local_value(db: &Database, path: &str) -> serde_json::Value {
    serde_json::json!({"credential_path":path,"identity":db.marker})
}
pub(super) fn bind_local(directory: &FsPath, path: &str) -> Result<(), String> {
    let db = database()?;
    let marker = directory.join("postgres-credential-binding.json");
    let expected = local_value(&db, path);
    match std::fs::symlink_metadata(&marker) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= 2048 => {
            let actual: serde_json::Value = serde_json::from_slice(
                &std::fs::read(&marker).map_err(|_| "local credential binding unavailable")?,
            )
            .map_err(|_| "local credential binding invalid")?;
            if actual == expected {
                return Ok(());
            }
            // Explicit replica enrollment may change only the marker path,
            // never namespace, authority, retained deployment or checkpoint.
            if actual.get("identity") != expected.get("identity") {
                return Err("local credential authority differs".into());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err("local credential binding unavailable".into()),
    }
    persist(
        &marker,
        &serde_json::to_vec(&expected).map_err(|_| "local binding encoding failed")?,
    )
    .map_err(|_| "local credential enrollment publication failed".into())
}
pub(super) fn validate_local(directory: &FsPath, path: &str) -> Result<(), String> {
    let db = database()?;
    let marker = directory.join("postgres-credential-binding.json");
    let meta =
        std::fs::symlink_metadata(&marker).map_err(|_| "local credential enrollment missing")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 2048 {
        return Err("invalid local credential enrollment".into());
    }
    let actual: serde_json::Value = serde_json::from_slice(
        &std::fs::read(marker).map_err(|_| "local credential enrollment unreadable")?,
    )
    .map_err(|_| "invalid local credential enrollment")?;
    if actual != local_value(&db, path) {
        return Err("local credential enrollment differs".into());
    }
    Ok(())
}
