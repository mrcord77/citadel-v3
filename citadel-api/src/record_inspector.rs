//! Read-only packet inspection using an existing live KEK custody configuration.
use super::{custody_approval, kem_records};
use citadel_core::StateEnforcer;
use citadel_keystore::{
    record_inspection::{self, InspectionInput},
    InMemoryAuditSink, Keystore, LinuxFileRootKeyProvider, LocalPilotConfig,
};
use std::{
    io::Read,
    os::fd::AsRawFd,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};
use tokio::sync::RwLock;

pub(super) async fn run(input_file: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    let config = LocalPilotConfig::from_env()?;
    // Pin the input bytes before any interactive custody approval reads stdin.
    let mut bytes = Vec::new();
    if let Some(input_file) = input_file {
        if !input_file.is_absolute() {
            return Err("inspection input file must be absolute".into());
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(input_file)?;
        let meta = file.metadata()?;
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || (meta.uid() != 0 && meta.uid() != uid)
            || meta.len() > 8 * 1024 * 1024
        {
            return Err("expected a private operator-owned inspection input file".into());
        }
        file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    } else {
        std::io::stdin()
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
    }
    if bytes.len() > 8 * 1024 * 1024 {
        return Err("oversize inspection input".into());
    }
    let input: InspectionInput = serde_json::from_slice(&bytes)?;
    let data = std::env::var("CITADEL_DATA_DIR")?;
    let path = Path::new(&data);
    custody_approval::trusted_path(path, true)?;
    super::device_enrollment::check(path, None)?;
    let keys = path.join("keys");
    custody_approval::trusted_path(&keys, true)?;
    for entry in std::fs::read_dir(&keys)? {
        custody_approval::trusted_path(&entry?.path(), false)?;
    }
    custody_approval::trusted_path(&path.join("live-kek-migration.lock"), false)?;
    // The operator snapshots the existing lock alongside the keys. Read-only
    // inspection cannot create a lock, audit file, replay store or key directory.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.join("live-kek-migration.lock"))?;
    // SAFETY: flock receives a live owned file descriptor and retains no pointer.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err("snapshot is in use by a live KEK migration".into());
    }
    citadel_keystore::rekey_fence::check(path)?;
    let proposal = kem_records::Proposal::load(path, false)?;
    if let Some(anchor) = custody_approval::anchor(path)? {
        if input_file.is_none() && anchor.join("external.json").exists() {
            return Err("external custody inspection requires a trusted input JSON file and the existing approval relay".into());
        }
        custody_approval::check(&anchor, &proposal.digest)?;
    }
    let bindings = proposal.bindings(1)?;
    let provider = LinuxFileRootKeyProvider::open(&config.root_key_file)?;
    let storage = record_inspection::load_snapshot(&path.join("keys"))?;
    let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
    let keystore =
        Keystore::with_root_key_provider(storage, Arc::new(InMemoryAuditSink::new()), &provider)?
            .with_live_custody(Arc::new(bindings))
            .with_enforcer(enforcer.clone());
    let authorization = {
        let mut state = enforcer.write().await;
        state.register_key(input.destination_key_id.clone(), Some(input.domain.clone()));
        state
            .authorize_decrypt(&input.destination_key_id, Some(&input.domain))
            .map_err(|_| "inspection authorization denied")?
    };
    let report = record_inspection::inspect(&keystore, &authorization, input).await?;
    println!("{}", serde_json::to_string(&report)?);
    Ok(())
}
