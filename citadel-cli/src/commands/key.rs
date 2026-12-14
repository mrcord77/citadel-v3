// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Key management subcommands.

use crate::CliContext;
use citadel_keystore::{
    graph::KeyGraph, storage::FileBackend, IntegrityChainSink, KeyId, KeyType, Keystore, PolicyId,
};
use clap::Subcommand;
use std::sync::Arc;

#[derive(Subcommand, Debug)]
pub enum KeyAction {
    /// Compact already-destroyed native leaf metadata into a permanent public tombstone.
    Retire {
        id: String,
        #[arg(long)]
        operation_id: String,
        #[arg(long)]
        expected_revision: u64,
        #[arg(long)]
        inventory_revision: u64,
        #[arg(long)]
        confirm: bool,
    },
    /// Manage declared native record, backup and metadata references offline.
    Retention {
        id: String,
        #[command(subcommand)]
        action: super::retirement::RetentionAction,
    },

    /// Display the key hierarchy as an ASCII tree.
    Graph,

    /// Show detailed metadata for a specific key.
    Inspect {
        /// Key ID (full or prefix).
        id: String,
    },

    /// Inspect direct native version references in one offline fenced Linux store.
    Dependents {
        /// Exact canonical key ID (32 lowercase hexadecimal characters).
        id: String,
        /// Existing parent version to inspect.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        version: u32,
    },

    /// Generate a new key.
    Generate {
        /// Human-readable name.
        #[arg(long)]
        name: String,

        /// Key purpose or algorithm ID, for example dek, EcdsaSecp256k1, raw-aes256-gcm.
        #[arg(long, default_value = "dek")]
        key_type: String,

        /// Parent key ID (required for kek, dek, hybrid-id).
        #[arg(long)]
        parent: Option<String>,

        /// Policy ID to associate.
        #[arg(long)]
        policy: Option<String>,

        /// Activate the key immediately after generation.
        #[arg(long)]
        activate: bool,
    },

    /// Activate a pending key in an offline file store.
    Activate {
        /// Exact canonical key ID.
        id: String,
    },

    /// Rotate an active key (creates new version, keeps old for decryption).
    Rotate {
        /// Key ID to rotate.
        id: String,
    },

    /// Revoke a key (emergency deactivation).
    Revoke {
        /// Key ID to revoke.
        id: String,

        /// Reason for revocation (required).
        #[arg(long)]
        reason: String,
    },

    /// Destroy a key (purge material — irreversible).
    Destroy {
        /// Key ID to destroy.
        id: String,

        /// Confirm you understand this is irreversible.
        #[arg(long)]
        confirm: bool,
    },

    /// Move live children between active KEKs in one domain. Stop all other writers first.
    MigrateParent {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        /// Commit at most this many children during this invocation.
        #[arg(long)]
        max_children: Option<usize>,
    },

    /// Re-wrap a key under a different parent KEK (after parent rotation).
    Rewrap {
        /// Key ID to rewrap.
        id: String,

        /// New parent KEK ID. Omit to rewrap under the external master key.
        #[arg(long)]
        parent: Option<String>,
    },
}

pub async fn run(ctx: &CliContext, action: KeyAction) -> i32 {
    match action {
        KeyAction::Retire {
            id,
            operation_id,
            expected_revision,
            inventory_revision,
            confirm,
        } => {
            super::retirement::retire(
                ctx,
                &id,
                &operation_id,
                expected_revision,
                inventory_revision,
                confirm,
            )
            .await
        }
        KeyAction::Retention { id, action } => {
            super::retirement::retention(ctx, &id, &action).await
        }
        KeyAction::Graph => cmd_graph(ctx).await,
        KeyAction::Inspect { id } => cmd_inspect(ctx, &id).await,
        KeyAction::Dependents { id, version } => super::dependents::run(ctx, &id, version),
        KeyAction::Generate {
            name,
            key_type,
            parent,
            policy,
            activate,
        } => {
            cmd_generate(
                ctx,
                &name,
                &key_type,
                parent.as_deref(),
                policy.as_deref(),
                activate,
            )
            .await
        }
        KeyAction::Activate { id } => {
            if id.len() != 32
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                eprintln!("Expected a full lowercase hexadecimal key ID");
                return 1;
            }
            let result = match open_keystore(ctx) {
                Ok(store) => store
                    .activate(&KeyId::new(&id))
                    .await
                    .map_err(|e| e.to_string()),
                Err(error) => Err(error),
            };
            match result {
                Ok(()) => {
                    println!("Activated key: {id}");
                    0
                }
                Err(error) => {
                    eprintln!("Error activating key: {error}");
                    1
                }
            }
        }
        KeyAction::Rotate { id } => cmd_rotate(ctx, &id).await,
        KeyAction::Revoke { id, reason } => cmd_revoke(ctx, &id, &reason).await,
        KeyAction::Destroy { id, confirm } => cmd_destroy(ctx, &id, confirm).await,
        KeyAction::MigrateParent {
            from,
            to,
            max_children,
        } => {
            let result = match open_keystore(ctx) {
                Ok(store) => {
                    store
                        .migrate_wrapping_parent(
                            &KeyId::new(&from),
                            &KeyId::new(&to),
                            max_children.unwrap_or(usize::MAX),
                        )
                        .await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok((moved, remaining)) => {
                    println!("migrated={moved} remaining={remaining}");
                    if remaining == 0 {
                        0
                    } else {
                        2
                    }
                }
                Err(error) => {
                    eprintln!("Parent migration failed: {error}");
                    1
                }
            }
        }
        KeyAction::Rewrap { id, parent } => cmd_rewrap(ctx, &id, parent.as_deref()).await,
    }
}

// ---------------------------------------------------------------------------
// Keystore factory
// ---------------------------------------------------------------------------

pub(super) fn open_keystore(ctx: &CliContext) -> Result<Keystore, String> {
    // P100: Removed set_var("CITADEL_ALLOW_PLAINTEXT_KEYS") and set_var("CITADEL_ENV").
    // The CLI must use the same env rules as production:
    //   - CITADEL_MASTER_KEY set → keys are wrapped at rest (production)
    //   - CITADEL_ALLOW_PLAINTEXT_KEYS=1 + CITADEL_ENV=development → dev mode
    //   - Neither → fails closed (Keystore::new enforces this)
    // Operators must set dev mode explicitly outside the process if needed.
    let storage = FileBackend::new(ctx.keys_dir()).map_err(|e| format!("storage: {}", e))?;
    let audit =
        IntegrityChainSink::open_file(ctx.audit_path()).map_err(|e| format!("audit: {}", e))?;
    let mut store = Keystore::new(Arc::new(storage), Arc::new(audit));
    citadel_keystore::signing_policy_config::load_configured(&mut store)?;
    Ok(store)
}

fn parse_key_type(s: &str) -> Option<KeyType> {
    match s.to_lowercase().as_str() {
        "root" => Some(KeyType::Root),
        "domain" => Some(KeyType::Domain),
        "kek" | "keyencrypting" => Some(KeyType::KeyEncrypting),
        "dek" | "dataencrypting" => Some(KeyType::DataEncrypting),
        "hybrid-id" | "hybrididentity" => Some(KeyType::HybridIdentity),
        "ecdsap256" | "ec-sign-p256-sha256" => Some(KeyType::EcdsaP256),
        "ecdsap384" | "ec-sign-p384-sha384" => Some(KeyType::EcdsaP384),
        "ecdsasecp256k1" | "ec-sign-secp256k1-sha256" => Some(KeyType::EcdsaSecp256k1),
        "rsapss3072sha256" | "rsa-sign-pss-3072-sha256" => Some(KeyType::RsaPss3072Sha256),
        "rsapkcs13072sha256" | "rsa-sign-pkcs1-3072-sha256" => Some(KeyType::RsaPkcs13072Sha256),
        "ed25519" | "ec-sign-ed25519" => Some(KeyType::Ed25519),
        "slhdsasha2128s" | "slh-dsa-sha2-128s" if cfg!(feature = "slh-signing") => {
            Some(KeyType::SlhDsaSha2128s)
        }
        "rsaoaep3072sha256" | "rsa-decrypt-oaep-3072-sha256" => Some(KeyType::RsaOaep3072Sha256),
        "signing" | "sign" => Some(KeyType::Signing),
        "mldsa87" | "ml-dsa-87" => Some(KeyType::MlDsa87),
        "mac" | "hmac" => Some(KeyType::Mac),
        "symmetric" | "aes" => Some(KeyType::Symmetric),
        "raw-aes128-gcm" | "rawaes128gcm" => Some(KeyType::RawAes128Gcm),
        "raw-aes256-gcm" | "rawaes256gcm" => Some(KeyType::RawAes256Gcm),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// graph
// ---------------------------------------------------------------------------

async fn cmd_graph(ctx: &CliContext) -> i32 {
    let keys = match FileBackend::inspect_effective_keys(&ctx.keys_dir()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error: cannot list keys: {}", e);
            return 1;
        }
    };

    if ctx.output_json {
        // JSON output: just the flat key list with parent references.
        let json: Vec<serde_json::Value> = keys
            .iter()
            .map(|k| {
                serde_json::json!({
                    "id": k.id.as_str(),
                    "name": k.name,
                    "type": format!("{}", k.key_type),
                    "state": format!("{}", k.state),
                    "version": k.current_version,
                    "parent_id": k.parent_id.as_ref().map(|p| p.as_str()),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json).unwrap_or_default()
        );
        return 0;
    }

    let graph = KeyGraph::build(&keys);
    println!("Citadel Key Hierarchy");
    println!("{}", "═".repeat(60));
    println!();
    print!("{}", graph.render());
    println!();
    println!("  {}", graph.summary());
    0
}

// ---------------------------------------------------------------------------
// inspect
// ---------------------------------------------------------------------------

async fn cmd_inspect(ctx: &CliContext, id_prefix: &str) -> i32 {
    let keys = match FileBackend::inspect_effective_keys(&ctx.keys_dir()) {
        Ok(keys) => keys,
        Err(e) => {
            eprintln!("Error: cannot list keys: {}", e);
            return 1;
        }
    };
    let mut matching: Vec<_> = keys
        .into_iter()
        .filter(|k| k.id.as_str().starts_with(id_prefix) || k.name == id_prefix)
        .collect();

    if matching.is_empty() {
        eprintln!("Error: no key found matching '{}'", id_prefix);
        return 1;
    }
    if matching.len() > 1 {
        eprintln!(
            "Error: multiple keys match '{}'; be more specific:",
            id_prefix
        );
        for k in &matching {
            eprintln!("  {} ({})", k.id.as_str(), k.name);
        }
        return 1;
    }

    let mut key = matching.remove(0);
    if ctx.output_json {
        // Only project public version metadata. The storage serializer includes secret material.
        let versions: Vec<_> = std::mem::take(&mut key.versions)
            .into_iter()
            .map(|v| {
                let mut metadata = serde_json::json!({
                    "version": v.version,
                    "created_at": v.created_at,
                    "disabled": v.disabled,
                    "destroyed": v.is_destroyed(),
                    "public_key_hex": v.public_key_hex,
                    "wrapping_key_id": v.wrapping_key_id,
                    "wrapping_key_version": v.wrapping_key_version,
                    "wrap_nonce_hex": v.wrap_nonce_hex,
                });
                if let Some(mode) = v.wrapping_mode {
                    metadata["wrapping_mode"] = serde_json::json!(mode);
                }
                metadata
            })
            .collect();
        let mut metadata = serde_json::json!(key);
        metadata["versions"] = versions.into();
        println!(
            "{}",
            serde_json::to_string_pretty(&metadata).unwrap_or_default()
        );
        return 0;
    }

    println!("Key: {} ({})", key.name, key.id.as_str());
    println!("{}", "─".repeat(60));
    println!("  Type:            {}", key.key_type);
    println!("  Role:            {}", key.role());
    println!("  State:           {}", key.state);
    println!("  Current version: {}", key.current_version);
    println!("  Total versions:  {}", key.versions.len());
    if let Some(receipt) = &key.retirement {
        println!("  Retired:         {}", receipt.retired_at);
        println!("  Retirement:      {}", receipt.operation_id);
    }
    println!("  Usage count:     {}", key.usage_count);
    println!(
        "  Created:         {}",
        key.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    );
    if let Some(at) = key.activated_at {
        println!(
            "  Activated:       {}",
            at.strftime("%Y-%m-%d %H:%M:%S UTC")
        );
    }
    if let Some(pid) = &key.parent_id {
        println!("  Parent ID:       {}", pid.as_str());
    }
    if let Some(pol) = &key.policy_id {
        println!("  Policy:          {}", pol.as_str());
    }
    println!();
    println!("  Versions:");
    for v in &key.versions {
        let wm = v.effective_wrapping_mode();
        println!(
            "    v{}: {} | wrapping: {}",
            v.version,
            if v.is_destroyed() {
                "DESTROYED"
            } else if v.disabled {
                "DISABLED"
            } else if v.is_citadel_wrapped() {
                "CitadelWrapped"
            } else if v.is_aes_wrapped() {
                "AES-GCM"
            } else {
                "Plaintext"
            },
            wm.summary()
        );
    }
    0
}

// ---------------------------------------------------------------------------
// generate
// ---------------------------------------------------------------------------

async fn cmd_generate(
    ctx: &CliContext,
    name: &str,
    key_type_str: &str,
    parent: Option<&str>,
    policy: Option<&str>,
    activate: bool,
) -> i32 {
    let kt = match parse_key_type(key_type_str) {
        Some(kt) => kt,
        None => {
            eprintln!(
                "Error: unknown key type '{}'. Valid: root, domain, kek, dek, hybrid-id, signing, mac, symmetric",
                key_type_str
            );
            return 1;
        }
    };

    let ks = match open_keystore(ctx) {
        Ok(ks) => ks,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    let parent_id = parent.map(KeyId::new);
    let policy_id = policy.map(PolicyId::new);

    let id = match ks.generate(name, kt, policy_id, parent_id).await {
        Ok(id) => id,
        Err(e) => {
            eprintln!("Error generating key: {}", e);
            return 1;
        }
    };

    if activate {
        if let Err(e) = ks.activate(&id).await {
            eprintln!("Error activating key: {}", e);
            return 1;
        }
        println!("Generated and activated key: {}", id.as_str());
    } else {
        println!("Generated key (PENDING): {}", id.as_str());
        println!("Activate with: citadel key activate {}", id.as_str());
    }
    0
}

// ---------------------------------------------------------------------------
// rotate
// ---------------------------------------------------------------------------

async fn cmd_rotate(ctx: &CliContext, id: &str) -> i32 {
    let ks = match open_keystore(ctx) {
        Ok(ks) => ks,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    match ks.rotate(&KeyId::new(id)).await {
        Ok(new_id) => {
            println!(
                "Rotated key {} — now active with new version",
                new_id.as_str()
            );
            0
        }
        Err(e) => {
            eprintln!("Error rotating key: {}", e);
            1
        }
    }
}

// ---------------------------------------------------------------------------
// revoke
// ---------------------------------------------------------------------------

async fn cmd_revoke(ctx: &CliContext, id: &str, reason: &str) -> i32 {
    let ks = match open_keystore(ctx) {
        Ok(ks) => ks,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    match ks.revoke(&KeyId::new(id), reason).await {
        Ok(()) => {
            println!("Revoked key {}", id);
            0
        }
        Err(e) => {
            eprintln!("Error revoking key: {}", e);
            1
        }
    }
}

// ---------------------------------------------------------------------------
// destroy
// ---------------------------------------------------------------------------

async fn cmd_destroy(ctx: &CliContext, id: &str, confirm: bool) -> i32 {
    if !confirm {
        eprintln!(
            "Error: --confirm is required. Key destruction is IRREVERSIBLE.\n\
             Run with --confirm if you are sure."
        );
        return 1;
    }

    let ks = match open_keystore(ctx) {
        Ok(ks) => ks,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    match ks.destroy(&KeyId::new(id)).await {
        Ok(()) => {
            println!("Destroyed key {} — material purged", id);
            0
        }
        Err(e) => {
            eprintln!("Error destroying key: {}", e);
            1
        }
    }
}

// ─── rewrap ───────────────────────────────────────────────────────────────────

async fn cmd_rewrap(ctx: &CliContext, id: &str, parent: Option<&str>) -> i32 {
    let ks = match open_keystore(ctx) {
        Ok(ks) => ks,
        Err(e) => {
            eprintln!("Error: {}", e);
            return 1;
        }
    };

    let new_parent = parent.map(KeyId::new);
    match ks.rewrap(&KeyId::new(id), new_parent.as_ref()).await {
        Ok(()) => {
            match parent {
                Some(p) => println!("Rewrapped {} under parent {}", id, p),
                None => println!("Rewrapped {} under external master key", id),
            }
            0
        }
        Err(e) => {
            eprintln!("Error rewrapping key: {}", e);
            1
        }
    }
}
