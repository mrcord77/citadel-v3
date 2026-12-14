//! Separately retained rollback floor for the PostgreSQL resource catalog.
use super::*;

#[derive(Clone)]
pub(super) struct Checkpoint {
    path: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    id: String,
    namespace: String,
    authority: String,
    revision: i64,
    digest: String,
}

pub(super) struct Locked {
    _lease: std::fs::File,
    path: PathBuf,
    record: Option<Record>,
}

fn digest(catalog: &Catalog) -> Result<String, ReplayError> {
    let bytes = serde_json::to_vec(catalog).map_err(|_| database_error())?;
    Ok(hex::encode(sha2::Sha256::digest(bytes)))
}

impl Checkpoint {
    pub fn configured() -> Result<Option<Self>, String> {
        match std::env::var_os("CITADEL_POSTGRES_CATALOG_CHECKPOINT") {
            None => Ok(None),
            Some(path) => {
                let path = PathBuf::from(path);
                if !path.is_absolute() || path.file_name().is_none() {
                    return Err("catalog checkpoint requires an absolute file path".into());
                }
                Ok(Some(Self { path }))
            }
        }
    }

    pub fn path(&self) -> &FsPath {
        &self.path
    }

    pub fn lock(&self, initialize: bool) -> Result<Locked, ReplayError> {
        let mut lease_path = self.path.as_os_str().to_os_string();
        lease_path.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let lease = options.open(lease_path).map_err(|_| database_error())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match lease.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => return Err(database_error()),
            }
        }
        let record = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= 2048 => Some(
                serde_json::from_slice(&std::fs::read(&self.path).map_err(|_| database_error())?)
                    .map_err(|_| database_error())?,
            ),
            Err(error) if initialize && error.kind() == std::io::ErrorKind::NotFound => None,
            _ => return Err(database_error()),
        };
        Ok(Locked {
            _lease: lease,
            path: self.path.clone(),
            record,
        })
    }
}

impl Locked {
    pub fn enroll(
        &mut self,
        identity: &(String, String),
        expected: Option<&str>,
        catalog: &Catalog,
    ) -> Result<String, ReplayError> {
        if self.record.is_none() {
            if expected.is_some() {
                return Err(database_error());
            }
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).map_err(|_| database_error())?;
            self.record = Some(Record {
                version: 1,
                id: hex::encode(id),
                namespace: identity.0.clone(),
                authority: identity.1.clone(),
                revision: catalog.generation,
                digest: digest(catalog)?,
            });
            self.save()?;
        }
        let id = self.record.as_ref().ok_or_else(database_error)?.id.clone();
        // An administrator may finish enrollment interrupted after the file
        // was synced and before its database marker committed.
        self.check(identity, Some(expected.unwrap_or(&id)), catalog)?;
        self.advance(catalog)?;
        Ok(id)
    }

    pub fn check(
        &self,
        identity: &(String, String),
        expected: Option<&str>,
        catalog: &Catalog,
    ) -> Result<(), ReplayError> {
        let record = self.record.as_ref().ok_or_else(database_error)?;
        if record.version != 1
            || record.namespace != identity.0
            || record.authority != identity.1
            || record.id.len() != 32
            || hex::decode(&record.id).is_err()
            || expected != Some(record.id.as_str())
            || record.revision < 0
            || catalog.generation < record.revision
            || (catalog.generation == record.revision && digest(catalog)? != record.digest)
        {
            return Err(database_error());
        }
        Ok(())
    }

    pub fn advance(&mut self, catalog: &Catalog) -> Result<(), ReplayError> {
        let record = self.record.as_mut().ok_or_else(database_error)?;
        let current_digest = digest(catalog)?;
        if catalog.generation < record.revision
            || (catalog.generation == record.revision && current_digest != record.digest)
        {
            return Err(database_error());
        }
        if catalog.generation > record.revision {
            record.revision = catalog.generation;
            record.digest = current_digest;
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> Result<(), ReplayError> {
        let bytes = serde_json::to_vec(self.record.as_ref().ok_or_else(database_error)?)
            .map_err(|_| database_error())?;
        persist(&self.path, &bytes).map_err(|_| database_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_generations_survive_reopen_without_changing_resources() {
        let directory = tempfile::tempdir().unwrap();
        let checkpoint = Checkpoint {
            path: directory.path().join("catalog.json"),
        };
        let identity = ("fixture-namespace".into(), "fixture-authority".into());
        let mut catalog = Catalog {
            schema_version: 1,
            handles: BTreeMap::new(),
            creations: BTreeMap::new(),
            imports: BTreeMap::new(),
            resources: BTreeMap::new(),
            generation: 7,
        };
        let original_digest = digest(&catalog).unwrap();
        let mut locked = checkpoint.lock(true).unwrap();
        let id = locked.enroll(&identity, None, &catalog).unwrap();
        // A claim changes only the database generation, not the resource JSON.
        catalog.generation = 8;
        locked.advance(&catalog).unwrap();
        drop(locked);
        let mut locked = checkpoint.lock(false).unwrap();
        locked.check(&identity, Some(&id), &catalog).unwrap();
        assert_eq!(locked.record.as_ref().unwrap().revision, 8);
        assert_eq!(digest(&catalog).unwrap(), original_digest);
        // Acknowledgement advances again; retrying it leaves the floor intact.
        catalog.generation = 9;
        locked.advance(&catalog).unwrap();
        let acknowledged = std::fs::read(checkpoint.path()).unwrap();
        locked.advance(&catalog).unwrap();
        assert_eq!(std::fs::read(checkpoint.path()).unwrap(), acknowledged);
        drop(locked);
        let locked = checkpoint.lock(false).unwrap();
        locked.check(&identity, Some(&id), &catalog).unwrap();
        // Admission must refuse stale delivery state at either earlier floor.
        for generation in [7, 8] {
            catalog.generation = generation;
            assert!(locked.check(&identity, Some(&id), &catalog).is_err());
        }
        assert_eq!(std::fs::read(checkpoint.path()).unwrap(), acknowledged);
    }
}
