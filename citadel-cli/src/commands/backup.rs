// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! `citadel backup` subcommands.

use crate::CliContext;
use citadel_keystore::{
    backup::{create_backup, restore_inventory, verify_backup},
    revocations::Revocations,
    storage::{FileBackend, StorageBackend},
    KeyState,
};
use clap::Subcommand;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Subcommand, Debug)]
pub enum BackupAction {
    /// Initialize independent revocation history from the current offline inventory.
    InitRevocations,
    /// Create an encrypted backup of all key metadata.
    Create {
        /// Output file path (e.g. backup.ctdlbak).
        #[arg(value_name = "OUTPUT")]
        destination: PathBuf,
    },
    /// Create one authenticated native key and resource-catalog recovery package.
    CreateNative {
        #[arg(value_name = "OUTPUT")]
        destination: PathBuf,
    },
    /// Restore a native recovery package into a fresh directory, or resume its interrupted restore.
    RestoreNative { path: PathBuf },
    /// Report wrapping dependencies of one authenticated archive, including retained native imports.
    WrappingInventory { path: PathBuf },
    /// Verify a backup file can be decrypted and parsed.
    Verify {
        /// Backup file to verify.
        path: PathBuf,
    },
    /// Restore key metadata from an encrypted backup.
    Restore {
        /// Backup file to restore from.
        path: PathBuf,

        /// Dry run — decode and show what would be restored without writing.
        #[arg(long)]
        dry_run: bool,

        /// Replace existing key records during an offline restore.
        /// Without this flag, conflicting keys are reported and skipped.
        /// Existing revoked and destroyed records are protected from rollback.
        #[arg(long)]
        overwrite: bool,
    },
}

pub async fn run(ctx: &CliContext, action: BackupAction) -> i32 {
    match action {
        BackupAction::InitRevocations => {
            let result = (|| -> Result<(), String> {
                let journal = Revocations::configured()
                    .map_err(|e| e.to_string())?
                    .ok_or("configure both revocation directories")?;
                let keys_dir = ctx.keys_dir();
                std::fs::create_dir_all(&keys_dir).map_err(|e| e.to_string())?;
                journal
                    .check_location(&keys_dir)
                    .map_err(|e| e.to_string())?;
                if keys_dir
                    .join(".revocation-authority")
                    .try_exists()
                    .map_err(|e| e.to_string())?
                {
                    return Err("already enrolled key directory".into());
                }
                let keys = FileBackend::inspect_keys(&ctx.keys_dir()).map_err(|e| e.to_string())?;
                journal.initialize(&keys).map_err(|e| e.to_string())
            })();
            match result {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Cannot initialize revocations: {e}");
                    1
                }
            }
        }
        BackupAction::Create { destination } => cmd_create(ctx, &destination).await,
        BackupAction::CreateNative { destination } => cmd_create_native(ctx, &destination),
        BackupAction::RestoreNative { path } => cmd_restore_native(ctx, &path),
        BackupAction::WrappingInventory { path } => {
            let result = load_master_key().and_then(|master| {
                let data = std::fs::read(path).map_err(|error| error.to_string())?;
                citadel_keystore::backup::wrapping_inventory(&data, &master)
            });
            match result {
                Ok(inventory) => {
                    println!("{inventory}");
                    0
                }
                Err(error) => {
                    eprintln!("Error reading archive inventory: {error}");
                    1
                }
            }
        }
        BackupAction::Verify { path } => cmd_verify(&path).await,
        BackupAction::Restore {
            path,
            dry_run,
            overwrite,
        } => cmd_restore(ctx, &path, dry_run, overwrite).await,
    }
}

fn load_master_key() -> Result<Zeroizing<[u8; 32]>, String> {
    let hex_str = std::env::var("CITADEL_MASTER_KEY").map_err(|_| "CITADEL_MASTER_KEY not set")?;
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| format!("CITADEL_MASTER_KEY invalid hex: {}", e))?;
    if bytes.len() != 32 {
        return Err(format!(
            "CITADEL_MASTER_KEY must be 32 bytes, got {}",
            bytes.len()
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

async fn cmd_create(ctx: &CliContext, output: &PathBuf) -> i32 {
    let master_key = match load_master_key() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    let storage = match FileBackend::new(ctx.keys_dir()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    let keys = match storage.list() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error listing keys: {}", e);
            return 1;
        }
    };

    let data = match create_backup(&keys, &master_key) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error creating backup: {}", e);
            return 1;
        }
    };

    if let Err(e) = std::fs::write(output, &data) {
        eprintln!("Error writing backup file: {}", e);
        return 1;
    }

    println!(
        "Backup created: {:?} ({} bytes, {} keys)",
        output,
        data.len(),
        keys.len()
    );
    0
}

async fn cmd_verify(path: &PathBuf) -> i32 {
    let master_key = match load_master_key() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error reading backup: {}", e);
            return 1;
        }
    };

    match verify_backup(&data, &master_key) {
        Ok((count, created_at)) => {
            println!(
                "Backup valid: {} key(s), created {}",
                count,
                created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            );
            0
        }
        Err(e) => {
            eprintln!("Backup verification FAILED: {}", e);
            1
        }
    }
}

async fn cmd_restore(ctx: &CliContext, path: &PathBuf, dry_run: bool, overwrite: bool) -> i32 {
    let master_key = match load_master_key() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error reading backup: {}", e);
            return 1;
        }
    };

    let (keys, excluded) = match restore_inventory(&data, &master_key) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error decrypting backup: {}", e);
            return 1;
        }
    };

    if excluded != 0 {
        println!("{excluded} archived key(s) excluded by independent revocation history.");
    }
    // Restore is an offline operation. Check every record before writing the first.
    let keys_dir = ctx.keys_dir();
    let mut pending = Vec::new();
    let mut skipped = 0usize;
    let mut seen = std::collections::HashSet::new();
    for key in &keys {
        if !seen.insert(&key.id) {
            eprintln!(
                "Restore refused: duplicate key ID {} in backup.",
                key.id.as_str()
            );
            return 1;
        }
        match FileBackend::inspect_key(&keys_dir, &key.id) {
            Ok(Some(_)) if !overwrite => {
                eprintln!("Skipping existing key '{}' ({})", key.name, key.id.as_str());
                skipped += 1;
            }
            Ok(Some(existing))
                if matches!(existing.state, KeyState::Revoked | KeyState::Destroyed) =>
            {
                if existing.state == key.state {
                    // Preserve the local record, including its key material and lifecycle dates.
                    skipped += 1;
                } else if existing.state == KeyState::Revoked && key.state == KeyState::Destroyed {
                    pending.push(key);
                } else {
                    eprintln!(
                        "Restore refused: key '{}' ({}) is {} locally and {} in the backup.",
                        key.name,
                        key.id.as_str(),
                        existing.state,
                        key.state
                    );
                    return 1;
                }
            }
            Ok(_) => pending.push(key),
            Err(e) => {
                eprintln!("Cannot inspect existing key '{}': {}", key.name, e);
                return 1;
            }
        }
    }

    if dry_run {
        println!(
            "Dry run: {} key(s) to restore, {} skipped.",
            pending.len(),
            skipped
        );
        for key in pending {
            println!("  {} ({}) - {}", key.name, key.id.as_str(), key.state);
        }
        return 0;
    }

    let storage = match FileBackend::new(keys_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };
    let mut restored = 0usize;
    let mut errors = 0usize;
    for key in pending {
        match storage.put(key) {
            Ok(()) => {
                println!("  Restored: {} ({})", key.name, key.id.as_str());
                restored += 1;
            }
            Err(e) => {
                eprintln!("  Error restoring {}: {}", key.name, e);
                errors += 1;
            }
        }
    }

    println!(
        "Restore complete: {}/{} restored, {} skipped (conflict), {} error(s).",
        restored,
        keys.len(),
        skipped,
        errors
    );
    if errors > 0 {
        1
    } else {
        0
    }
}

fn cmd_create_native(ctx: &CliContext, output: &Path) -> i32 {
    let result = (|| -> Result<(), String> {
        let master = load_master_key()?;
        let history = Revocations::configured()
            .map_err(|e| e.to_string())?
            .ok_or("native backup requires independently retained authority")?;
        let deployment = history.deployment().map_err(|e| e.to_string())?;
        let bound = std::fs::read_to_string(ctx.keys_dir().join(".revocation-authority"))
            .map_err(|_| "native source is not enrolled")?;
        if bound != deployment {
            return Err("native source belongs to another authority".into());
        }
        let catalog = std::fs::read(ctx.data_dir.join("resource-collections.json"))
            .map_err(|_| "native source resource catalog unavailable")?;
        let storage = FileBackend::new(ctx.keys_dir()).map_err(|e| e.to_string())?;
        let keys = storage.list().map_err(|e| e.to_string())?;
        let package =
            citadel_keystore::backup::create_native_backup(&keys, &catalog, &master, &deployment)?;
        citadel_keystore::backup::publish_native_backup(output, &package)?;
        println!(
            "Native recovery package created with {} keys and its authenticated resource catalog",
            keys.len()
        );
        Ok(())
    })();
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("Native backup refused: {error}");
            1
        }
    }
}

fn cmd_restore_native(ctx: &CliContext, path: &Path) -> i32 {
    let result = (|| -> Result<usize, String> {
        let master = load_master_key()?;
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        citadel_keystore::backup::restore_native_package(&ctx.data_dir, &bytes, &master)
    })();
    match result {
        Ok(count) => {
            println!(
                "Native package restored: {count} recoverable keys and its authenticated catalog"
            );
            0
        }
        Err(error) => {
            eprintln!("Native restore refused: {error}");
            1
        }
    }
}
