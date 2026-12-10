// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! `citadel audit` subcommands.

use crate::CliContext;
use citadel_keystore::IntegrityChainSink;
use clap::Subcommand;
use std::io::{BufRead, BufReader};

#[derive(Subcommand, Debug)]
pub enum AuditAction {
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
            eprintln!("Error: unknown format '{}' — use 'jsonl' or 'json'", format);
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
