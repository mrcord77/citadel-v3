//! Separately retained rollback floor for the PostgreSQL credential authority.
use super::*;
#[cfg(target_os = "linux")]
use citadel_keystore::postgres_checkpoint_files::persist_checkpoint;
use citadel_keystore::postgres_checkpoint_files::{open_lease, read_json, validate_lease};
use sha2::Digest;

#[derive(Clone)]
pub(super) struct Checkpoint {
    path: PathBuf,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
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
    lease: std::fs::File,
    lease_path: PathBuf,
    path: PathBuf,
    record: Option<Record>,
}

fn digest(catalog: &Snapshot) -> Result<String, ReplayError> {
    let bytes = serde_json::to_vec(catalog).map_err(|_| failure())?;
    Ok(hex::encode(sha2::Sha256::digest(bytes)))
}

impl Checkpoint {
    pub fn configured() -> Result<Option<Self>, String> {
        match std::env::var_os("CITADEL_POSTGRES_CREDENTIAL_CHECKPOINT") {
            None => Ok(None),
            Some(path) => {
                let path = PathBuf::from(path);
                if !path.is_absolute() || path.file_name().is_none() {
                    return Err("credential checkpoint requires an absolute file path".into());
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
        let lease_path = PathBuf::from(lease_path);
        let lease = open_lease(&lease_path, initialize).map_err(|_| failure())?;
        let record = match read_json::<Record>(&self.path) {
            Ok(record) => Some(record),
            Err(error) if initialize && error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(failure()),
        };
        Ok(Locked {
            lease,
            lease_path,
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
        catalog: &Snapshot,
    ) -> Result<String, ReplayError> {
        if self.record.is_none() {
            if expected.is_some() {
                return Err(failure());
            }
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).map_err(|_| failure())?;
            self.record = Some(Record {
                version: 1,
                id: hex::encode(id),
                namespace: identity.0.clone(),
                authority: identity.1.clone(),
                revision: catalog.generation,
                digest: digest(catalog)?,
            });
            self.save(true)?;
        }
        let id = self.record.as_ref().ok_or_else(failure)?.id.clone();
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
        catalog: &Snapshot,
    ) -> Result<(), ReplayError> {
        self.retained()?;
        let record = self.record.as_ref().ok_or_else(failure)?;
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
            return Err(failure());
        }
        Ok(())
    }

    pub fn advance(&mut self, catalog: &Snapshot) -> Result<(), ReplayError> {
        self.retained()?;
        let record = self.record.as_mut().ok_or_else(failure)?;
        let current_digest = digest(catalog)?;
        if catalog.generation < record.revision
            || (catalog.generation == record.revision && current_digest != record.digest)
        {
            return Err(failure());
        }
        if catalog.generation > record.revision {
            record.revision = catalog.generation;
            record.digest = current_digest;
            self.save(false)?;
        }
        Ok(())
    }

    fn retained(&self) -> Result<(), ReplayError> {
        validate_lease(&self.lease, &self.lease_path).map_err(|_| failure())?;
        let actual = read_json::<Record>(&self.path).map_err(|_| failure())?;
        if self.record.as_ref() != Some(&actual) {
            return Err(failure());
        }
        Ok(())
    }

    fn save(&self, initializing: bool) -> Result<(), ReplayError> {
        validate_lease(&self.lease, &self.lease_path).map_err(|_| failure())?;
        let bytes =
            serde_json::to_vec(self.record.as_ref().ok_or_else(failure)?).map_err(|_| failure())?;
        #[cfg(target_os = "linux")]
        let saved = persist_checkpoint(&self.path, &bytes, initializing);
        #[cfg(not(target_os = "linux"))]
        let saved = if initializing {
            persist(&self.path, &bytes)
        } else {
            persist_with(&self.path, &bytes, replace_existing)
        };
        saved.map_err(|_| failure())
    }
}

#[cfg(not(target_os = "linux"))]
fn replace_existing(temporary: &FsPath, target: &FsPath) -> std::io::Result<()> {
    std::fs::metadata(target)?;
    std::fs::rename(temporary, target)
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn delayed_checkpoint_write_cannot_recreate_a_withdrawn_floor() {
    let dir = tempfile::tempdir().unwrap();
    let floor = dir.path().join("floor");
    persist_checkpoint(&floor, b"before", true).unwrap();
    persist_checkpoint(&floor, b"new", false).unwrap();
    assert_eq!(std::fs::read(&floor).unwrap(), b"new");
    std::fs::remove_file(&floor).unwrap();
    assert!(persist_checkpoint(&floor, b"late", false).is_err());
    assert!(dir.path().read_dir().unwrap().next().is_none());
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn enrolled() -> (tempfile::TempDir, Checkpoint, Snapshot) {
        let directory = tempfile::tempdir().unwrap();
        let checkpoint = Checkpoint {
            path: directory.path().join("credentials.json"),
        };
        let snapshot = Snapshot {
            generation: 0,
            store: ApiKeyStore { keys: Vec::new() },
        };
        checkpoint
            .lock(true)
            .unwrap()
            .enroll(&("11".repeat(32), "22".repeat(16)), None, &snapshot)
            .unwrap();
        (directory, checkpoint, snapshot)
    }

    #[test]
    fn cached_read_refuses_a_withdrawn_lease() {
        let (directory, checkpoint, snapshot) = enrolled();
        let mut locked = checkpoint.lock(false).unwrap();
        let lease = directory.path().join("credentials.json.lock");
        std::fs::rename(&lease, directory.path().join("held.lock")).unwrap();
        assert!(locked.advance(&snapshot).is_err());
        assert!(!lease.exists());
    }

    #[test]
    fn cached_read_refuses_a_withdrawn_floor() {
        let (_directory, checkpoint, snapshot) = enrolled();
        let mut locked = checkpoint.lock(false).unwrap();
        std::fs::remove_file(&checkpoint.path).unwrap();
        assert!(locked.advance(&snapshot).is_err());
        assert!(!checkpoint.path.exists());
    }

    #[test]
    fn mutation_refuses_a_replaced_lease_inode() {
        let (directory, checkpoint, mut snapshot) = enrolled();
        let mut locked = checkpoint.lock(false).unwrap();
        let original = std::fs::read(&checkpoint.path).unwrap();
        let lease = directory.path().join("credentials.json.lock");
        std::fs::rename(&lease, directory.path().join("held.lock")).unwrap();
        std::fs::write(&lease, b"").unwrap();
        snapshot.generation = 1;
        assert!(locked.advance(&snapshot).is_err());
        assert_eq!(std::fs::read(&checkpoint.path).unwrap(), original);
    }
}
