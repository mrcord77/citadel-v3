//! Offline metadata retention and retirement under the existing exclusive fences.
use crate::CliContext;
use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum RetentionAction {
    /// Inspect the independently retained reference inventory.
    Inspect,
    /// Enroll the complete declared native reference scope.
    Enroll {
        #[arg(long)]
        inventory_id: String,
        #[arg(long)]
        confirm_complete: bool,
    },
    /// Retain a record, backup or external metadata reference.
    Retain {
        #[arg(long)]
        reference_id: String,
        #[arg(long, value_parser = ["record", "backup", "metadata"])]
        kind: String,
        #[arg(long)]
        content_sha256: String,
        #[arg(long, value_delimiter = ',')]
        key_versions: Vec<u32>,
        #[arg(long)]
        expected_revision: u64,
    },
    /// Release one reference using retained disposal or migration evidence.
    Release {
        #[arg(long)]
        reference_id: String,
        #[arg(long)]
        evidence_sha256: String,
        #[arg(long)]
        expected_revision: u64,
    },
}

#[cfg(target_os = "linux")]
fn writer_fences(
    data: &std::path::Path,
) -> Result<(std::fs::File, std::fs::File, std::fs::File), String> {
    use std::os::unix::fs::OpenOptionsExt;
    if !std::fs::symlink_metadata(data)
        .map_err(|error| error.to_string())?
        .is_dir()
    {
        return Err("existing regular data directory required".into());
    }
    let directory = std::fs::File::open(data).map_err(|error| error.to_string())?;
    directory
        .try_lock()
        .map_err(|_| "store is in use by an API, CLI or rekey operation")?;
    citadel_keystore::rekey_fence::check(data).map_err(|error| error.to_string())?;
    let migration = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(data.join("live-kek-migration.lock"))
        .map_err(|error| error.to_string())?;
    if !migration
        .metadata()
        .map_err(|error| error.to_string())?
        .is_file()
    {
        return Err("regular migration fence required".into());
    }
    migration
        .try_lock()
        .map_err(|_| "store is in use by migration")?;
    let writer = citadel_keystore::storage::acquire_store_writer(data)?;
    Ok((directory, migration, writer))
}

#[cfg(target_os = "linux")]
fn existing_store(ctx: &CliContext) -> Result<citadel_keystore::Keystore, String> {
    use citadel_keystore::{FileBackend, IntegrityChainSink, Keystore};
    use std::sync::Arc;
    if !std::fs::symlink_metadata(ctx.keys_dir())
        .map_err(|error| error.to_string())?
        .is_dir()
        || !std::fs::symlink_metadata(ctx.audit_path())
            .map_err(|error| error.to_string())?
            .is_file()
    {
        return Err("retirement requires existing regular key and audit storage".into());
    }
    let storage = FileBackend::new(ctx.keys_dir()).map_err(|error| error.to_string())?;
    let audit =
        IntegrityChainSink::open_file(ctx.audit_path()).map_err(|error| error.to_string())?;
    Ok(Keystore::new(Arc::new(storage), Arc::new(audit)))
}

fn report(ctx: &CliContext, value: serde_json::Value) -> i32 {
    if ctx.output_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("public receipt serialization")
        );
    } else if let Some(receipt) = value.get("retirement") {
        println!(
            "Retired metadata for {}. Operation {} retains its permanent public tombstone.",
            value["key_id"].as_str().unwrap_or(""),
            receipt["operation_id"].as_str().unwrap_or("")
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("public inventory serialization")
        );
    }
    0
}

pub async fn retention(ctx: &CliContext, id: &str, action: &RetentionAction) -> i32 {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, id, action);
        eprintln!("Retained metadata operations require a fenced Linux store.");
        1
    }
    #[cfg(target_os = "linux")]
    {
        let result = async {
            if !super::dependents::canonical_id(id) { return Err("exact canonical key ID required".to_string()); }
            let _read_guards;
            let _write_guards;
            if matches!(action, RetentionAction::Inspect) {
                _read_guards = Some(super::dependents::fences(&ctx.data_dir)?);
                _write_guards = None;
            } else {
                _read_guards = None;
                _write_guards = Some(writer_fences(&ctx.data_dir)?);
            }
            let store = existing_store(ctx)?;
            let key = citadel_keystore::KeyId::new(id);
            let request = match action {
                RetentionAction::Inspect => None,
                RetentionAction::Enroll { inventory_id, confirm_complete } => Some(serde_json::json!({"action":"enroll","inventory_id":inventory_id,"declared_complete":confirm_complete})),
                RetentionAction::Retain { reference_id, kind, content_sha256, key_versions, expected_revision } => Some(serde_json::json!({"action":"retain","reference_id":reference_id,"kind":kind,"content_sha256":content_sha256,"key_versions":key_versions,"expected_revision":expected_revision})),
                RetentionAction::Release { reference_id, evidence_sha256, expected_revision } => Some(serde_json::json!({"action":"release","reference_id":reference_id,"evidence_sha256":evidence_sha256,"expected_revision":expected_revision})),
            };
            let inventory = if let Some(request) = request {
                let change = serde_json::from_value(request).map_err(|error| format!("invalid retention request: {error}"))?;
                Some(store.change_retention_inventory(&key, &change, "local-cli").await.map_err(|error| error.to_string())?)
            } else { store.retention_inventory(&key).await.map_err(|error| error.to_string())? };
            Ok(serde_json::json!({"key_id":id,"inventory":inventory}))
        }.await;
        match result {
            Ok(value) => report(ctx, value),
            Err(error) => {
                eprintln!("Retention operation failed: {error}");
                1
            }
        }
    }
}

pub async fn retire(
    ctx: &CliContext,
    id: &str,
    operation_id: &str,
    expected_revision: u64,
    inventory_revision: u64,
    confirm: bool,
) -> i32 {
    if !confirm {
        eprintln!("Metadata retirement requires --confirm.");
        return 1;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ctx, id, operation_id, expected_revision, inventory_revision);
        eprintln!("Metadata retirement requires a fenced Linux store.");
        1
    }
    #[cfg(target_os = "linux")]
    {
        let result = async {
            if !super::dependents::canonical_id(id) { return Err("exact canonical key ID required".to_string()); }
            let _guards = writer_fences(&ctx.data_dir)?;
            let store = existing_store(ctx)?;
            let receipt = store.retire_key_metadata(&citadel_keystore::KeyId::new(id), operation_id,
                expected_revision, inventory_revision, "local-cli").await.map_err(|error| error.to_string())?;
            Ok(serde_json::json!({"key_id":id,"state":"Destroyed","primary_revision":receipt.result_primary_revision,"retirement":receipt}))
        }.await;
        match result {
            Ok(value) => report(ctx, value),
            Err(error) => {
                eprintln!("Metadata retirement failed: {error}");
                1
            }
        }
    }
}
