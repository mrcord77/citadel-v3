// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! `citadel replay` subcommands.

use crate::CliContext;
use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum ReplayAction {
    /// Show replay cache configuration and status.
    Status,
}

pub async fn run(ctx: &CliContext, action: ReplayAction) -> i32 {
    match action {
        ReplayAction::Status => cmd_status(ctx).await,
    }
}

async fn cmd_status(ctx: &CliContext) -> i32 {
    // P099 — Read CITADEL_REPLAY_STORE (canonical name matching the API).
    // Support CITADEL_REPLAY_BACKEND as a deprecated alias with a warning.
    let backend = match std::env::var("CITADEL_REPLAY_STORE") {
        Ok(v) => v,
        Err(_) => {
            // Deprecated alias — warn and use value if present.
            if let Ok(legacy) = std::env::var("CITADEL_REPLAY_BACKEND") {
                eprintln!(
                    "WARN: CITADEL_REPLAY_BACKEND is deprecated. \
                     Use CITADEL_REPLAY_STORE={} instead.",
                    legacy
                );
                legacy
            } else {
                "memory".into()
            }
        }
    };

    // The API initializes its file and Redis backends in fail-closed mode.
    let redis_configured = std::env::var("CITADEL_REDIS_URL").is_ok_and(|url| !url.is_empty());
    let missing_redis_url = backend == "redis" && !redis_configured;

    if ctx.output_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "backend": backend,
                "redis_url_configured": redis_configured,
                "fail_closed": true,
            }))
            .unwrap_or_default()
        );
        return i32::from(missing_redis_url);
    }

    println!("Replay Store Status");
    println!("{}", "═".repeat(40));
    println!("  Backend:     {}", backend);
    match backend.as_str() {
        "redis" if missing_redis_url => {
            eprintln!("CITADEL_REDIS_URL is required for the Redis backend");
            return 1;
        }
        "redis" => println!("  Redis URL:   configured"),
        "file" => {
            let replay_path = std::env::var_os("CITADEL_REPLAY_STORE_PATH")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| ctx.data_dir.join("replay.json"));
            println!("  Cache file:  {:?}", replay_path);
            if replay_path.exists() {
                let size = std::fs::metadata(&replay_path)
                    .map(|m| m.len())
                    .unwrap_or(0);
                println!("  File size:   {} bytes", size);
            } else {
                println!("  File size:   (not yet created)");
            }
        }
        _ => {
            println!("  Note:        In-memory — not persistent across restarts");
        }
    }
    println!("  Fail closed: yes");
    0
}
