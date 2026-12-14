//! Separately retained rollback floor for the PostgreSQL native key authority.
use super::*;
use rand_core::RngCore;
use sha2::Digest;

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
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let lease = options.open(lease_path).map_err(|_| failure())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match lease.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => return Err(failure()),
            }
        }
        let record = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= 2048 => Some(
                serde_json::from_slice(&std::fs::read(&self.path).map_err(|_| failure())?)
                    .map_err(|_| failure())?,
            ),
            Err(error) if initialize && error.kind() == std::io::ErrorKind::NotFound => None,
            _ => return Err(failure()),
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
            self.save()?;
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
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> Result<(), ReplayError> {
        let bytes =
            serde_json::to_vec(self.record.as_ref().ok_or_else(failure)?).map_err(|_| failure())?;
        persist(&self.path, &bytes).map_err(|_| failure())
    }
}
