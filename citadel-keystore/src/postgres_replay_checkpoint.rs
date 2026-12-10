//! Trusted retained generation for opted-in PostgreSQL replay namespaces.
use super::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone)]
pub(super) struct Checkpoint {
    directory: PathBuf,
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
    token: String,
}

pub(super) struct Locked {
    _lease: std::fs::File,
    path: PathBuf,
    record: Option<Record>,
}

fn unavailable() -> ReplayError {
    failure("PostgreSQL replay retained checkpoint unavailable or database rollback detected")
}

impl Checkpoint {
    pub fn configured(namespace: &[u8; 32]) -> Result<Option<Self>, ReplayError> {
        match std::env::var_os("CITADEL_POSTGRES_REPLAY_CHECKPOINT_DIR") {
            None => Ok(None),
            Some(directory) => {
                let directory = PathBuf::from(directory);
                if !directory.is_absolute() {
                    return Err(failure("replay checkpoint requires an absolute directory"));
                }
                let path = directory.join(format!("{}.json", hex::encode(namespace)));
                Ok(Some(Self { directory, path }))
            }
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn lock(&self, initialize: bool) -> Result<Locked, ReplayError> {
        let mut lease_path = self.path.as_os_str().to_os_string();
        lease_path.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let lease = options.open(lease_path).map_err(|_| unavailable())?;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            match lease.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Err(unavailable()),
            }
        }
        let record = match std::fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= 2048 => Some(
                serde_json::from_slice(&std::fs::read(&self.path).map_err(|_| unavailable())?)
                    .map_err(|_| unavailable())?,
            ),
            Err(error) if initialize && error.kind() == std::io::ErrorKind::NotFound => None,
            _ => return Err(unavailable()),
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
        namespace: &[u8],
        authority: &[u8],
        expected: Option<&str>,
        revision: i64,
        token: &[u8],
    ) -> Result<String, ReplayError> {
        if self.record.is_none() {
            if expected.is_some() || revision < 0 || token.len() != 32 {
                return Err(unavailable());
            }
            let mut id = [0u8; 16];
            OsRng.try_fill_bytes(&mut id).map_err(|_| unavailable())?;
            self.record = Some(Record {
                version: 1,
                id: hex::encode(id),
                namespace: hex::encode(namespace),
                authority: hex::encode(authority),
                revision,
                token: hex::encode(token),
            });
            self.save()?;
        }
        let id = self.record.as_ref().ok_or_else(unavailable)?.id.clone();
        self.check(
            namespace,
            authority,
            Some(expected.unwrap_or(&id)),
            revision,
            token,
        )?;
        self.advance(revision, token)?;
        Ok(id)
    }

    pub fn check(
        &self,
        namespace: &[u8],
        authority: &[u8],
        expected: Option<&str>,
        revision: i64,
        token: &[u8],
    ) -> Result<(), ReplayError> {
        let record = self.record.as_ref().ok_or_else(unavailable)?;
        if record.version != 1
            || record.namespace != hex::encode(namespace)
            || record.authority != hex::encode(authority)
            || record.revision < 0
            || record.id.len() != 32
            || hex::decode(&record.id).is_err()
            || record.token.len() != 64
            || hex::decode(&record.token).is_err()
            || token.len() != 32
            || expected != Some(record.id.as_str())
            || revision < record.revision
            || (revision == record.revision && record.token != hex::encode(token))
        {
            return Err(unavailable());
        }
        Ok(())
    }

    pub fn advance(&mut self, revision: i64, token: &[u8]) -> Result<(), ReplayError> {
        let record = self.record.as_mut().ok_or_else(unavailable)?;
        if revision < record.revision
            || token.len() != 32
            || (revision == record.revision && record.token != hex::encode(token))
        {
            return Err(unavailable());
        }
        if revision > record.revision {
            record.revision = revision;
            record.token = hex::encode(token);
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> Result<(), ReplayError> {
        let bytes = serde_json::to_vec(self.record.as_ref().ok_or_else(unavailable)?)
            .map_err(|_| unavailable())?;
        persist(&self.path, &bytes)
    }
}

pub(super) fn persist(path: &Path, bytes: &[u8]) -> Result<(), ReplayError> {
    let mut random = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| unavailable())?;
    let temporary = path.with_extension(format!("tmp-{}", hex::encode(random)));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(|_| unavailable())?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| unavailable())?;
        std::fs::rename(&temporary, path).map_err(|_| unavailable())?;
        #[cfg(unix)]
        std::fs::File::open(path.parent().ok_or_else(unavailable)?)
            .and_then(|parent| parent.sync_all())
            .map_err(|_| unavailable())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}
