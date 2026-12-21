// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! `citadel audit` subcommands.

use crate::CliContext;
use citadel_keystore::IntegrityChainSink;
use clap::Subcommand;
use std::io::{BufRead, BufReader};

#[derive(Subcommand, Debug)]
pub enum AuditAction {
    /// Recover an incomplete final record using an independently retained exact checkpoint.
    RecoverTail {
        #[arg(long)]
        checkpoint_count: u64,
        #[arg(long)]
        checkpoint_sha256: String,
        /// New private file that preserves the entire damaged log.
        #[arg(long)]
        archive: std::path::PathBuf,
        /// Acknowledge that an incomplete access record will be removed.
        #[arg(long, required = true)]
        confirm_data_loss: bool,
        /// For a zero-filled failed write, explicitly acknowledge its exact byte length.
        #[arg(long)]
        zero_tail_bytes: Option<u64>,
    },
    /// Export audit log as JSONL or pretty JSON.
    Export {
        /// Destination file, or the global output mode (text/json). Use ./json for a file named json.
        #[arg(long)]
        output: Option<String>,

        /// Format: jsonl (one event per line) or json (array).
        #[arg(long)]
        format: Option<String>,

        /// Maximum number of events to export.
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Verify the SHA-256 integrity chain in the audit log.
    VerifyChain {
        /// Number of records in an independently retained observation.
        #[arg(long, requires = "checkpoint_sha256")]
        checkpoint_count: Option<u64>,
        /// Full SHA-256 digest of the last record in that observation.
        #[arg(long, requires = "checkpoint_count")]
        checkpoint_sha256: Option<String>,
    },
}

pub async fn run(ctx: &CliContext, action: AuditAction) -> i32 {
    match action {
        AuditAction::RecoverTail {
            checkpoint_count,
            checkpoint_sha256,
            archive,
            confirm_data_loss,
            zero_tail_bytes,
        } => {
            match recover_tail(
                &ctx.audit_path(),
                &archive,
                checkpoint_count,
                &checkpoint_sha256,
                confirm_data_loss,
                zero_tail_bytes,
            ) {
                Ok(()) => {
                    println!(
                        "Audit prefix recovered. Preserved original at {}",
                        archive.display()
                    );
                    0
                }
                Err(e) => {
                    eprintln!("Audit recovery refused: {e}");
                    1
                }
            }
        }
        AuditAction::Export {
            output,
            format,
            limit,
        } => {
            let destination = output
                .as_deref()
                .filter(|value| !matches!(*value, "text" | "json"));
            let format =
                format
                    .as_deref()
                    .unwrap_or(if ctx.output_json { "json" } else { "jsonl" });
            cmd_export(ctx, destination.map(std::path::Path::new), format, limit).await
        }
        AuditAction::VerifyChain {
            checkpoint_count,
            checkpoint_sha256,
        } => cmd_verify_chain(ctx, checkpoint_count.zip(checkpoint_sha256.as_deref())).await,
    }
}

async fn cmd_export(
    ctx: &CliContext,
    output: Option<&std::path::Path>,
    format: &str,
    limit: Option<usize>,
) -> i32 {
    let audit_path = ctx.audit_path();
    if !audit_path.exists() {
        eprintln!("Error: audit log not found at {:?}", audit_path);
        return 1;
    }

    let file = match std::fs::File::open(&audit_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error opening audit log: {}", e);
            return 1;
        }
    };

    let reader = BufReader::new(file);
    let lines = reader
        .lines()
        .filter(|line| !matches!(line, Ok(text) if text.trim().is_empty()))
        .take(limit.unwrap_or(usize::MAX))
        .collect::<std::io::Result<Vec<_>>>();
    let lines = match lines {
        Ok(lines) => lines,
        Err(e) => {
            eprintln!("Error reading audit log: {}", e);
            return 1;
        }
    };

    let formatted = match format {
        "jsonl" => lines.join("\n"),
        "json" => {
            let events: Result<Vec<serde_json::Value>, _> =
                lines.iter().map(|l| serde_json::from_str(l)).collect();
            match events.and_then(|events| serde_json::to_string_pretty(&events)) {
                Ok(json) => json,
                Err(e) => {
                    eprintln!("Error exporting audit JSON: {}", e);
                    return 1;
                }
            }
        }
        _ => {
            eprintln!(
                "Error: unknown format '{}' â€” use 'jsonl' or 'json'",
                format
            );
            return 1;
        }
    };

    match output {
        Some(path) => {
            if let Err(e) = std::fs::write(path, &formatted) {
                eprintln!("Error writing output: {}", e);
                return 1;
            }
            println!("Exported {} event(s) to {:?}", lines.len(), path);
        }
        None => {
            println!("{}", formatted);
        }
    }
    0
}

async fn cmd_verify_chain(ctx: &CliContext, checkpoint: Option<(u64, &str)>) -> i32 {
    let path = ctx.audit_path();
    let result = match checkpoint {
        Some((count, digest)) => {
            IntegrityChainSink::verify_file_with_checkpoint(path, count, digest)
        }
        None => IntegrityChainSink::verify_file(path),
    };
    match result {
        Ok((count, digest)) if ctx.output_json => {
            println!(
                "{}",
                serde_json::json!({"record_count": count, "sha256": digest})
            );
            0
        }
        Ok((0, _)) => {
            println!("Audit log is empty. Nothing to verify.");
            0
        }
        Ok((verified, hash)) => {
            println!(
                "Chain intact. {} event(s) verified. Last hash: {}...",
                verified,
                &hash[..16]
            );
            0
        }
        Err(error) => {
            eprintln!("Audit chain verification failed: {}", error);
            1
        }
    }
}

/// Offline recovery deliberately accepts only a partial final record and an exact
/// independently retained checkpoint. The API must hold the same advisory lock.
#[cfg(target_os = "linux")]
fn recover_tail(
    path: &std::path::Path,
    archive: &std::path::Path,
    count: u64,
    digest: &str,
    confirm: bool,
    zero_tail_bytes: Option<u64>,
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::OpenOptionsExt;
    let invalid = |text| std::io::Error::new(std::io::ErrorKind::InvalidInput, text);
    if !confirm {
        return Err(invalid("explicit confirmation required"));
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.try_lock().map_err(std::io::Error::other)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(invalid("audit must be a regular file with one link"));
    }
    // Scan in bounded chunks. Bound the ambiguous tail before parsing it.
    let mut end = 0u64;
    let mut total = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        if let Some(i) = buffer[..n].iter().rposition(|b| *b == b'\n') {
            end = total + i as u64 + 1;
        }
        total += n as u64;
    }
    if end == 0 || end == total || total - end > 1024 * 1024 {
        return Err(invalid(
            "expected a bounded incomplete tail after complete records",
        ));
    }
    file.seek(SeekFrom::Start(end))?;
    let mut tail = Vec::new();
    (&mut file).take(total - end).read_to_end(&mut tail)?;
    if tail.len() as u64 != total - end {
        return Err(invalid("tail changed while reading"));
    }
    if let Some(expected) = zero_tail_bytes {
        if expected != total - end || !tail.iter().all(|b| *b == 0) {
            return Err(invalid("expected exactly the declared zero-filled tail"));
        }
    } else if !tail.starts_with(b"{")
        || !serde_json::from_slice::<serde_json::Value>(&tail).is_err_and(|e| e.is_eof())
    {
        return Err(invalid(
            "expected a truncated JSON object, refusing ambiguous data",
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    // The archive uses create_new so existing evidence is never overwritten.
    IntegrityChainSink::verify_exact_prefix((&mut file).take(end), count, digest)?;
    let mut preserved = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(archive)?;
    file.seek(SeekFrom::Start(0))?;
    if std::io::copy(&mut file, &mut preserved)? != total {
        return Err(invalid("audit changed"));
    }
    preserved.sync_all()?;
    let parent = archive
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()?;
    // Recompare bounded chunks before destructive mutation.
    preserved.seek(SeekFrom::Start(0))?;
    file.seek(SeekFrom::Start(0))?;
    let mut other = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        let m = preserved.read(&mut other)?;
        if n != m || buffer[..n] != other[..m] {
            return Err(invalid("archive differs"));
        }
        if n == 0 {
            break;
        }
    }
    let saved = std::fs::symlink_metadata(archive)?;
    let held = preserved.metadata()?;
    if saved.dev() != held.dev()
        || saved.ino() != held.ino()
        || saved.nlink() != 1
        || saved.len() != total
        || !saved.is_file()
    {
        return Err(invalid("archive path changed"));
    }
    preserved.seek(SeekFrom::Start(0))?;
    IntegrityChainSink::verify_exact_prefix((&mut preserved).take(end), count, digest)?;
    let current = std::fs::symlink_metadata(path)?;
    if current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
        || current.nlink() != 1
        || current.len() != total
    {
        return Err(invalid("original path changed"));
    }
    // Keep the original inode locked, retaining the archive even if truncation fails.
    file.set_len(end)?;
    file.sync_all()?;
    file.seek(SeekFrom::Start(0))?;
    IntegrityChainSink::verify_exact_prefix(&file, count, digest)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn recover_tail(
    _: &std::path::Path,
    _: &std::path::Path,
    _: u64,
    _: &str,
    _: bool,
    _: Option<u64>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "audit recovery requires Linux",
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod recovery_tests {
    use super::*;
    #[test]
    fn recovery_refuses_unconfirmed_complete_and_invalid_logs_without_modification() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit");
        let archive = dir.path().join("archive");
        for bytes in [b"partial".as_slice(), b"bad\npartial", b"complete\n"] {
            std::fs::write(&path, bytes).unwrap();
            assert!(recover_tail(&path, &archive, 1, &"0".repeat(64), false, None).is_err());
            assert!(recover_tail(&path, &archive, 1, &"0".repeat(64), true, None).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert!(!archive.exists());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn audit_tail_recovery_preserves_original_and_exact_checkpoint() {
    use citadel_keystore::{AuditEvent, AuditSinkSync};
    use citadel_keystore::{KeyId, KeyState, KeyType};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit");
    {
        let chain = IntegrityChainSink::open_file(&path).unwrap();
        chain.record(AuditEvent::key_event(
            &KeyId::new("recovery"),
            KeyType::Root,
            KeyState::Pending,
            citadel_keystore::audit::AuditAction::KeyGenerated,
        ));
    }
    let (count, digest) = IntegrityChainSink::verify_file(&path).unwrap();
    let prefix = std::fs::read(&path).unwrap();
    let mut damaged = prefix.clone();
    damaged.extend_from_slice(b"{");
    std::fs::write(&path, &damaged).unwrap();
    let archive = dir.path().join("evidence");
    recover_tail(&path, &archive, count, &digest, true, None).unwrap();
    assert_eq!(std::fs::read(&archive).unwrap(), damaged);
    assert_eq!(std::fs::read(&path).unwrap(), prefix);
    assert_eq!(
        IntegrityChainSink::verify_file(&path).unwrap(),
        (count, digest.clone())
    );
    let mut zero_damage = prefix.clone();
    zero_damage.extend_from_slice(&[0; 328]);
    std::fs::write(&path, &zero_damage).unwrap();
    let saved = dir.path().join("saved");
    for len in [None, Some(327), Some(329)] {
        assert!(recover_tail(&path, &saved, count, &digest, true, len).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), zero_damage);
    }
    recover_tail(&path, &saved, count, &digest, true, Some(328)).unwrap();
    assert_eq!(std::fs::read(saved).unwrap(), zero_damage);
    assert_eq!(std::fs::read(path).unwrap(), prefix);
}
