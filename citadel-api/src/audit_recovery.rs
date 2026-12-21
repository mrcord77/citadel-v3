// SPDX-License-Identifier: AGPL-3.0-or-later
use citadel_keystore::IntegrityChainSink;
use serde::Deserialize;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    record_count: u64,
    sha256: String,
}

pub(super) fn open(log: &str, checkpoint_path: Option<OsString>) -> io::Result<IntegrityChainSink> {
    let Some(path) = checkpoint_path else {
        return IntegrityChainSink::open_file(log);
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Inspect a FIFO without waiting indefinitely for another process to open it.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "audit checkpoint must be a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(1025).read_to_end(&mut bytes)?;
    if bytes.len() > 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "audit checkpoint exceeds 1024 bytes",
        ));
    }
    let checkpoint: Checkpoint = serde_json::from_slice(&bytes)?;
    IntegrityChainSink::open_file_with_checkpoint(log, checkpoint.record_count, &checkpoint.sha256)
}

// Move the real fixture file only at the requested append, after preflight.
// The locked writer itself detects the failed operation and latches the error.
#[cfg(test)]
pub(super) fn test_writer(
    sink: std::sync::Arc<dyn citadel_keystore::AuditSinkSync>,
    path: &str,
) -> std::sync::Arc<dyn citadel_keystore::AuditSinkSync> {
    use citadel_keystore::{AuditEvent, AuditSinkSync};
    use std::sync::Arc;
    struct TestWriter(Arc<dyn AuditSinkSync>, std::path::PathBuf);
    impl AuditSinkSync for TestWriter {
        fn record(&self, event: AuditEvent) {
            self.0.record(event)
        }
        fn check_health(&self) -> io::Result<()> {
            self.0.check_health()
        }
        fn poll_health(&self) -> io::Result<()> {
            self.0.poll_health()
        }
        fn try_record(&self, event: AuditEvent) -> io::Result<()> {
            if matches!(
                event.action,
                citadel_keystore::audit::AuditAction::SigningPerformed { .. }
            ) && self.1.with_extension("fail-signing-append").exists()
            {
                std::fs::rename(&self.1, self.1.with_file_name("retained-audit.jsonl"))?;
                std::fs::create_dir(&self.1)?;
            }
            self.0.try_record(event)
        }
    }
    Arc::new(TestWriter(sink, path.into()))
}
