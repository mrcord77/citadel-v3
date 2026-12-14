// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Citadel CLI — key management, diagnostics, migration, and backup.
//!
//! # Commands
//!
//! ```text
//! citadel doctor                     — deployment health check
//! citadel key graph                  — display hierarchy tree
//! citadel key generate               — create a new key
//! citadel key inspect <id>           — show key details
//! citadel key dependents <id> --version N — inspect direct native version references
//! citadel key rotate <id>            — rotate a key
//! citadel key revoke <id>            — revoke a key
//! citadel key destroy <id>           — destroy a key
//! citadel migrate hierarchy          — upgrade to V3 hierarchy
//! citadel audit export               — export audit log
//! citadel audit verify-chain         — verify audit hash chain
//! citadel backup create <path>       — create encrypted backup
//! citadel backup verify <path>       — verify backup integrity
//! citadel backup restore <path>      — restore from backup
//! citadel replay status              — show replay cache status
//! ```

use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod commands;
use commands::{audit, backup, doctor, key, migrate, replay};

// ---------------------------------------------------------------------------
// Global CLI args
// ---------------------------------------------------------------------------

#[derive(Parser, Debug)]
#[command(
    name = "citadel",
    version,
    about = "Citadel post-quantum key management — V3",
    long_about = "Citadel V3 CLI for managing post-quantum hybrid encryption keys.\n\n\
                  Run 'citadel doctor' first to verify your deployment is correctly configured."
)]
struct Cli {
    /// Citadel data directory (default: ./citadel-data or CITADEL_DATA_DIR).
    #[arg(
        long,
        env = "CITADEL_DATA_DIR",
        default_value = "./citadel-data",
        global = true
    )]
    data_dir: PathBuf,

    /// Output format: text (default) or json.
    #[arg(long, global = true)]
    output: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Initialize an operator-owned signing policy file (does not open a key store).
    InitSigningPolicy {
        path: PathBuf,
        #[arg(long)]
        id: String,
        /// JSON spelling of the immutable signing key type, e.g. Signing or Ed25519.
        #[arg(long)]
        key_type: String,
        #[arg(long)]
        max_signatures: u64,
        #[arg(long)]
        max_age_seconds: Option<u64>,
    },
    /// Run deployment health checks. Exits 0=all pass, 1=failure, 2=warnings.
    Doctor,

    /// Key management subcommands.
    Key {
        #[command(subcommand)]
        action: key::KeyAction,
    },

    /// Hierarchy migration.
    Migrate {
        #[command(subcommand)]
        action: migrate::MigrateAction,
    },

    /// Audit log operations.
    Audit {
        #[command(subcommand)]
        action: audit::AuditAction,
    },

    /// Backup and restore operations.
    Backup {
        #[command(subcommand)]
        action: backup::BackupAction,
    },

    /// Replay cache status.
    Replay {
        #[command(subcommand)]
        action: replay::ReplayAction,
    },
}

// ---------------------------------------------------------------------------
// Context passed to all command handlers
// ---------------------------------------------------------------------------

pub struct CliContext {
    pub data_dir: PathBuf,
    pub output_json: bool,
}

impl CliContext {
    fn new(data_dir: PathBuf, output: &str) -> Self {
        Self {
            data_dir,
            output_json: output == "json",
        }
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.data_dir.join("keys")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.data_dir.join("citadel-audit.jsonl")
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    // Initialize tracing (stderr only — stdout is for command output).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "citadel=warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    if let Commands::InitSigningPolicy {
        path,
        id,
        key_type,
        max_signatures,
        max_age_seconds,
    } = &cli.command
    {
        let result = serde_json::from_value(serde_json::Value::String(key_type.clone()))
            .map_err(|e| format!("key type: {e}"))
            .and_then(|kind| {
                citadel_keystore::signing_policy_config::initialize(
                    path,
                    citadel_keystore::signing_policy_config::SigningPolicy {
                        id: id.clone(),
                        name: id.clone(),
                        applies_to: vec![kind],
                        max_signatures: *max_signatures,
                        max_age_seconds: *max_age_seconds,
                    },
                )
            });
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        println!("Created {}", path.display());
        return;
    }
    let ctx = CliContext::new(cli.data_dir, cli.output.as_deref().unwrap_or("text"));
    if !matches!(
        &cli.command,
        Commands::Backup {
            action: backup::BackupAction::RestoreNative { .. }
                | backup::BackupAction::Verify { .. }
        }
    ) {
        if let Err(error) = citadel_keystore::backup::ensure_native_ready(&ctx.data_dir) {
            eprintln!("Cannot access store: {error}");
            std::process::exit(1);
        }
    }

    // This read-only query acquires its own exclusive existing fences. It must
    // precede bootstrap/custody dispatch and the ordinary shared directory lease.
    if let Commands::Key {
        action: key::KeyAction::Dependents { id, version },
    } = &cli.command
    {
        std::process::exit(commands::dependents::run(&ctx, id, *version));
    }

    if let Commands::Key { action } = &cli.command {
        let result = match action {
            key::KeyAction::Retire {
                id,
                operation_id,
                expected_revision,
                inventory_revision,
                confirm,
            } => Some(
                commands::retirement::retire(
                    &ctx,
                    id,
                    operation_id,
                    *expected_revision,
                    *inventory_revision,
                    *confirm,
                )
                .await,
            ),
            key::KeyAction::Retention { id, action } => {
                Some(commands::retirement::retention(&ctx, id, action).await)
            }
            _ => None,
        };
        if let Some(result) = result {
            std::process::exit(result);
        }
    }

    let writes_store = match &cli.command {
        Commands::Key { action } => !matches!(
            action,
            key::KeyAction::Graph
                | key::KeyAction::Inspect { .. }
                | key::KeyAction::Dependents { .. }
        ),
        Commands::Migrate {
            action:
                migrate::MigrateAction::Hierarchy {
                    execute, dry_run, ..
                },
        } => *execute && !*dry_run,
        Commands::Backup { action } => matches!(
            action,
            backup::BackupAction::InitRevocations
                | backup::BackupAction::CreateNative { .. }
                | backup::BackupAction::Restore { dry_run: false, .. }
        ),
        _ => false,
    };
    if writes_store {
        std::fs::create_dir_all(&ctx.data_dir).unwrap_or_else(|err| {
            eprintln!("Cannot open store: {err}");
            std::process::exit(1);
        });
    }
    #[cfg(target_os = "linux")]
    let _rekey_guard =
        citadel_keystore::rekey_fence::enter_existing(&ctx.data_dir).unwrap_or_else(|err| {
            eprintln!("Cannot access store: {err}");
            std::process::exit(1);
        });

    if matches!(
        &cli.command,
        Commands::Key { .. } | Commands::Migrate { .. } | Commands::Backup { .. }
    ) {
        let enrolled = match std::fs::symlink_metadata(ctx.data_dir.join(".device-root-v1")) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                eprintln!("Cannot inspect custody enrollment: {e}");
                std::process::exit(1);
            }
        };
        let initialize_history = matches!(
            &cli.command,
            Commands::Backup {
                action: backup::BackupAction::InitRevocations
            }
        );
        if (enrolled
            || matches!(
                std::env::var("CITADEL_PROFILE").as_deref(),
                Ok("device-root" | "external-root")
            ))
            && !initialize_history
        {
            eprintln!("Device-root keystores require the device-aware API. File-key CLI operations are unavailable.");
            std::process::exit(1);
        }
    }
    let _writer = writes_store.then(|| {
        citadel_keystore::storage::acquire_store_writer(&ctx.data_dir).unwrap_or_else(|err| {
            eprintln!("Cannot acquire file-store writer lease: {err}");
            std::process::exit(1);
        })
    });
    let exit_code = match cli.command {
        Commands::InitSigningPolicy { .. } => unreachable!(),
        Commands::Doctor => doctor::run(&ctx).await,
        Commands::Key { action } => key::run(&ctx, action).await,
        Commands::Migrate { action } => migrate::run(&ctx, action).await,
        Commands::Audit { action } => audit::run(&ctx, action).await,
        Commands::Backup { action } => backup::run(&ctx, action).await,
        Commands::Replay { action } => replay::run(&ctx, action).await,
    };

    std::process::exit(exit_code);
}
