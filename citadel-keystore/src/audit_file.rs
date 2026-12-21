// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Strict recovery of a single-writer JSONL audit chain. Existing bytes are never rewritten.

#[cfg(target_os = "linux")]
use super::AuditSinkSync;
#[cfg(not(target_os = "linux"))]
use super::FileAuditSink;
use super::{AuditEvent, ChainState, IntegrityChainSink};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, Mutex};

impl IntegrityChainSink {
    /// Verify a stored audit chain without opening it for writing.
    /// Returns the number of verified records and the final hash.
    pub fn verify_file(path: impl AsRef<Path>) -> io::Result<(u64, String)> {
        read_chain(&std::fs::File::open(path)?, None)
    }

    /// Verify the whole chain and require its prefix to match a trusted external observation.
    /// The count is the number of complete records present when the digest was retained.
    pub fn verify_file_with_checkpoint(
        path: impl AsRef<Path>,
        count: u64,
        digest: &str,
    ) -> io::Result<(u64, String)> {
        validate_checkpoint(count, digest)?;
        read_chain(&std::fs::File::open(path)?, Some((count, digest)))
    }

    /// Verify exactly the supplied complete records against a retained observation.
    /// This does not verify bytes outside the reader. Offline recovery supplies a
    /// bounded reader on the locked original and checks the remaining tail separately.
    pub fn verify_exact_prefix(reader: impl io::Read, count: u64, digest: &str) -> io::Result<()> {
        validate_checkpoint(count, digest)?;
        let (actual, _) = read_chain(reader, Some((count, digest)))?;
        if actual != count {
            return Err(invalid(
                actual,
                "checkpoint predates the final complete record",
            ));
        }
        Ok(())
    }

    /// Validate the existing log, recover its tail, and continue appending.
    ///
    /// Missing/empty files start at genesis. Invalid JSON, missing chain fields,
    /// sequence gaps, bad links, or a partial final line cause an error. Old broken
    /// logs must be preserved and explicitly recovered; they are never reset here.
    /// This constructor is for one process owning the log, not shared writers.
    /// A local hash chain cannot detect replacement of the entire log or tail deletion
    /// without an independently trusted checkpoint.
    pub fn open_file(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_from_checkpoint(path.as_ref(), None)
    }

    /// Resume only if the log contains the trusted prefix. Missing logs fail closed.
    pub fn open_file_with_checkpoint(
        path: impl AsRef<Path>,
        count: u64,
        digest: &str,
    ) -> io::Result<Self> {
        validate_checkpoint(count, digest)?;
        Self::open_from_checkpoint(path.as_ref(), Some((count, digest)))
    }

    fn open_from_checkpoint(path: &Path, checkpoint: Option<(u64, &str)>) -> io::Result<Self> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).append(true).create(checkpoint.is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        }
        let file = opts.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("audit path must be a regular file"));
        }
        #[cfg(target_os = "linux")]
        file.try_lock().map_err(io::Error::from)?;
        let (sequence, prev_hash) = read_chain(&file, checkpoint)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::File::open(parent)?.sync_all()?;
        }
        #[cfg(target_os = "linux")]
        let inner = {
            let writer = LockedWriter {
                expected: std::sync::atomic::AtomicU64::new(file.metadata()?.len()),
                file,
                path: path.to_owned(),
            };
            writer.check_health()?;
            Arc::new(writer)
        };
        #[cfg(not(target_os = "linux"))]
        let inner = Arc::new(FileAuditSink::new(path));
        Ok(Self {
            inner,
            state: Mutex::new(ChainState {
                sequence,
                prev_hash,
                failed: false,
            }),
            witness: None,
            anchor_interval: 1000,
        })
    }
}

fn validate_checkpoint(count: u64, digest: &str) -> io::Result<()> {
    if count == 0 || digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a positive record count and a SHA-256 hex digest",
        ));
    }
    Ok(())
}

fn read_chain(file: impl io::Read, checkpoint: Option<(u64, &str)>) -> io::Result<(u64, String)> {
    let mut reader = BufReader::new(file);
    let mut sequence = 0u64;
    let mut prev_hash = format!("{:x}", Sha256::digest(b"citadel-audit-genesis"));
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if !line.ends_with('\n') {
            return Err(invalid(sequence, "incomplete final record"));
        }
        let json = line.strip_suffix('\n').unwrap();
        let event: AuditEvent = serde_json::from_str(json)
            .map_err(|e| invalid(sequence, &format!("invalid event: {e}")))?;
        if event.sequence != Some(sequence) {
            return Err(invalid(sequence, "sequence gap or reset"));
        }
        if event.prev_hash.as_deref() != Some(prev_hash.as_str()) {
            return Err(invalid(sequence, "hash link mismatch"));
        }
        // Hash the exact stored bytes, matching the writer and CLI verifier.
        prev_hash = format!("{:x}", Sha256::digest(json.as_bytes()));
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| invalid(sequence, "sequence exhausted"))?;
        if let Some((count, digest)) = checkpoint {
            if count == sequence && !prev_hash.eq_ignore_ascii_case(digest) {
                return Err(invalid(sequence, "retained checkpoint digest differs"));
            }
        }
    }
    if checkpoint.is_some_and(|(count, _)| sequence < count) {
        return Err(invalid(
            sequence,
            "audit log ends before retained checkpoint",
        ));
    }
    Ok((sequence, prev_hash))
}

fn invalid(sequence: u64, reason: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("audit record {sequence}: {reason}; preserve the log and recover explicitly"),
    )
}

// Keep the same open file description through verification, append and sync.
// IntegrityChainSink serializes every call to its private writer.
#[cfg(target_os = "linux")]
struct LockedWriter {
    file: std::fs::File,
    path: std::path::PathBuf,
    expected: std::sync::atomic::AtomicU64,
}

#[cfg(target_os = "linux")]
impl AuditSinkSync for LockedWriter {
    fn check_health(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let current = std::fs::symlink_metadata(&self.path)?;
        let held = self.file.metadata()?;
        if !current.is_file()
            || held.nlink() != 1
            || current.dev() != held.dev()
            || current.ino() != held.ino()
            || held.len() != self.expected.load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(io::Error::other("audit file replaced, linked or resized"));
        }
        Ok(())
    }

    fn record(&self, event: AuditEvent) {
        if let Err(error) = self.try_record(event) {
            tracing::error!(%error, "audit append failed");
        }
    }

    fn try_record(&self, event: AuditEvent) -> io::Result<()> {
        use std::io::Write;
        self.check_health()?;
        let mut bytes = serde_json::to_vec(&event).map_err(io::Error::other)?;
        bytes.push(b'\n');
        (&self.file).write_all(&bytes)?;
        self.file.sync_all()?;
        self.expected
            .fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
        self.check_health()
    }
}
