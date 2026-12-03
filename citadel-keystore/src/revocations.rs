// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independently retained terminal key states for offline recovery.
use crate::types::{KeyMetadata, KeyState};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Revocations {
    journal_dir: PathBuf,
    checkpoint_dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
pub struct History {
    deployment: String,
    terminal: BTreeMap<String, KeyState>,
}

impl History {
    pub fn deployment(&self) -> &str {
        &self.deployment
    }

    pub(crate) fn bind_store(&self, dir: &Path) -> io::Result<()> {
        let marker = dir.join(".revocation-authority");
        match fs::read_to_string(&marker) {
            Ok(id) if id == self.deployment => Ok(()),
            Ok(_) => Err(invalid(
                "key store belongs to a different revocation authority",
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => install(
                dir,
                ".revocation-authority",
                self.deployment.as_bytes(),
                true,
            ),
            Err(e) => Err(e),
        }
    }

    pub fn blocks(&self, key: &KeyMetadata) -> bool {
        match self.terminal.get(key.id.as_str()) {
            Some(KeyState::Revoked) => {
                !matches!(key.state, KeyState::Revoked | KeyState::Destroyed)
            }
            Some(KeyState::Destroyed) => key.state != KeyState::Destroyed,
            _ => false,
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn install(dir: &Path, name: &str, content: &[u8], initialize: bool) -> io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(content)?;
    tmp.as_file().sync_all()?;
    if initialize {
        tmp.persist_noclobber(dir.join(name))?;
    } else {
        tmp.persist(dir.join(name))?;
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

impl Revocations {
    pub fn configured() -> io::Result<Option<Self>> {
        match (
            std::env::var_os("CITADEL_REVOCATION_DIR"),
            std::env::var_os("CITADEL_CHECKPOINT_DIR"),
        ) {
            (None, None) => Ok(None),
            (Some(journal), Some(checkpoint)) => {
                let journal_dir = fs::canonicalize(journal)?;
                let checkpoint_dir = fs::canonicalize(checkpoint)?;
                if journal_dir.starts_with(&checkpoint_dir)
                    || checkpoint_dir.starts_with(&journal_dir)
                {
                    return Err(invalid(
                        "journal and checkpoint require separate directories",
                    ));
                }
                Ok(Some(Self {
                    journal_dir,
                    checkpoint_dir,
                }))
            }
            _ => Err(invalid(
                "configure both revocation journal and checkpoint directories",
            )),
        }
    }

    pub fn check_location(&self, key_dir: &Path) -> io::Result<()> {
        let keys = fs::canonicalize(key_dir)?;
        let data = keys
            .parent()
            .ok_or_else(|| invalid("key directory needs a parent"))?;
        if self.journal_dir.starts_with(data) || self.checkpoint_dir.starts_with(data) {
            return Err(invalid(
                "revocation history must be outside the data directory",
            ));
        }
        Ok(())
    }

    fn lock(&self, write: bool) -> io::Result<File> {
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.journal_dir.join("journal.lock"))?;
        if write {
            file.lock()?;
        } else {
            file.lock_shared()?;
        }
        Ok(file)
    }

    fn checked(&self) -> io::Result<History> {
        let bytes = fs::read(self.journal_dir.join("revocations.json"))?;
        let checkpoint = fs::read_to_string(self.checkpoint_dir.join("checkpoint.sha256"))?;
        if hex::encode(Sha256::digest(&bytes)) != checkpoint {
            return Err(invalid(
                "revocation journal disagrees with the independently retained checkpoint",
            ));
        }
        let history: History = serde_json::from_slice(&bytes)?;
        if history
            .terminal
            .values()
            .any(|state| !matches!(state, KeyState::Revoked | KeyState::Destroyed))
        {
            return Err(invalid("invalid terminal key state in revocation journal"));
        }
        Ok(history)
    }

    pub fn snapshot(&self) -> io::Result<History> {
        let _lock = self.lock(false)?;
        self.checked()
    }

    fn save(&self, history: &History, initialize: bool) -> io::Result<()> {
        let bytes = serde_json::to_vec(history)?;
        install(&self.journal_dir, "revocations.json", &bytes, initialize)?;
        install(
            &self.checkpoint_dir,
            "checkpoint.sha256",
            hex::encode(Sha256::digest(&bytes)).as_bytes(),
            initialize,
        )
    }

    pub fn initialize(&self, keys: &[KeyMetadata]) -> io::Result<()> {
        let _lock = self.lock(true)?;
        if self.checkpoint_dir.join("checkpoint.sha256").try_exists()? {
            return Err(invalid("checkpoint already exists"));
        }
        let mut id = [0; 16];
        OsRng.fill_bytes(&mut id);
        let terminal = keys
            .iter()
            .filter(|k| matches!(k.state, KeyState::Revoked | KeyState::Destroyed))
            .map(|k| (k.id.as_str().to_owned(), k.state))
            .collect();
        self.save(
            &History {
                deployment: hex::encode(id),
                terminal,
            },
            true,
        )
    }

    pub(crate) fn before_put(&self, key: &KeyMetadata) -> io::Result<()> {
        let terminal = matches!(key.state, KeyState::Revoked | KeyState::Destroyed);
        let _guard = self.lock(terminal)?;
        let mut history = self.checked()?;
        if history.blocks(key) {
            return Err(invalid("key state conflicts with revocation history"));
        }
        if terminal && history.terminal.get(key.id.as_str()) != Some(&key.state) {
            history
                .terminal
                .insert(key.id.as_str().to_owned(), key.state);
            self.save(&history, false)?;
        }
        Ok(())
    }
}
