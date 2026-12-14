//! Separately retained rollback floor for the PostgreSQL native key authority.
use super::*;
use crate::postgres_checkpoint_files::{
    open_lease, persist_checkpoint as persist_floor, read_json, validate_lease as valid_lease,
};
use rand_core::RngCore;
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
    let value = serde_json::to_value(catalog).map_err(|_| failure())?;
    let bytes = serde_json::to_vec(&canonical_json(value)).map_err(|_| failure())?;
    Ok(hex::encode(sha2::Sha256::digest(bytes)))
}

impl Checkpoint {
    pub fn configured() -> Result<Option<Self>, String> {
        match std::env::var_os("CITADEL_POSTGRES_NATIVE_CHECKPOINT") {
            None => Ok(None),
            Some(path) => {
                let path = PathBuf::from(path);
                if !path.is_absolute() || path.file_name().is_none() {
                    return Err("native checkpoint requires an absolute file path".into());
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
            rand_core::OsRng
                .try_fill_bytes(&mut id)
                .map_err(|_| failure())?;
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
        valid_lease(&self.lease, &self.lease_path).map_err(|_| failure())?;
        let actual = read_json::<Record>(&self.path).map_err(|_| failure())?;
        if self.record.as_ref() != Some(&actual) {
            return Err(failure());
        }
        Ok(())
    }

    fn save(&self, initializing: bool) -> Result<(), ReplayError> {
        valid_lease(&self.lease, &self.lease_path).map_err(|_| failure())?;
        let bytes =
            serde_json::to_vec(self.record.as_ref().ok_or_else(failure)?).map_err(|_| failure())?;
        persist_floor(&self.path, &bytes, initializing).map_err(|_| failure())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn enrolled() -> (tempfile::TempDir, Checkpoint, Snapshot) {
        let directory = tempfile::tempdir().unwrap();
        let checkpoint = Checkpoint {
            path: directory.path().join("floor.json"),
        };
        let snapshot = Snapshot {
            generation: 0,
            keys: BTreeMap::new(),
        };
        checkpoint
            .lock(true)
            .unwrap()
            .enroll(&("11".repeat(32), "22".repeat(16)), None, &snapshot)
            .unwrap();
        (directory, checkpoint, snapshot)
    }

    #[test]
    fn missing_lease_is_refused_without_recreation() {
        let (directory, checkpoint, _) = enrolled();
        let lease = directory.path().join("floor.json.lock");
        std::fs::remove_file(&lease).unwrap();
        assert!(checkpoint.lock(false).is_err());
        assert!(!lease.exists());
    }

    #[test]
    fn in_flight_advance_refuses_a_withdrawn_floor() {
        let (_directory, checkpoint, mut snapshot) = enrolled();
        let mut locked = checkpoint.lock(false).unwrap();
        std::fs::remove_file(&checkpoint.path).unwrap();
        snapshot.generation = 1;
        assert!(locked.advance(&snapshot).is_err());
        assert!(!checkpoint.path.exists());
    }

    #[test]
    fn in_flight_advance_refuses_a_replaced_lease() {
        let (directory, checkpoint, mut snapshot) = enrolled();
        let mut locked = checkpoint.lock(false).unwrap();
        let original = std::fs::read(&checkpoint.path).unwrap();
        let lease = directory.path().join("floor.json.lock");
        std::fs::rename(&lease, directory.path().join("held.lock")).unwrap();
        std::fs::write(&lease, b"").unwrap();
        snapshot.generation = 1;
        assert!(locked.advance(&snapshot).is_err());
        assert_eq!(std::fs::read(&checkpoint.path).unwrap(), original);
    }

    #[test]
    fn symlink_floor_and_lease_are_refused_without_following() {
        use std::os::unix::fs::symlink;
        let (directory, checkpoint, _) = enrolled();
        let held = directory.path().join("held.json");
        std::fs::rename(&checkpoint.path, &held).unwrap();
        let original = std::fs::read(&held).unwrap();
        symlink(&held, &checkpoint.path).unwrap();
        assert!(checkpoint.lock(false).is_err());
        assert_eq!(std::fs::read(&held).unwrap(), original);
        std::fs::remove_file(&checkpoint.path).unwrap();
        std::fs::rename(held, &checkpoint.path).unwrap();
        let lease = directory.path().join("floor.json.lock");
        let held_lease = directory.path().join("held.lock");
        std::fs::rename(&lease, &held_lease).unwrap();
        symlink(held_lease, &lease).unwrap();
        assert!(checkpoint.lock(false).is_err());
        assert_eq!(std::fs::read(&checkpoint.path).unwrap(), original);
    }

    #[test]
    fn atomic_publication_preserves_existing_floor_and_cleans_failed_temporary() {
        let directory = tempfile::tempdir().unwrap();
        let floor = directory.path().join("floor");
        persist_floor(&floor, b"before", true).unwrap();
        assert!(persist_floor(&floor, b"reenrollment", true).is_err());
        assert_eq!(std::fs::read(&floor).unwrap(), b"before");
        persist_floor(&floor, b"after", false).unwrap();
        assert_eq!(std::fs::read(&floor).unwrap(), b"after");
        std::fs::remove_file(&floor).unwrap();
        assert!(persist_floor(&floor, b"late", false).is_err());
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    }
}
