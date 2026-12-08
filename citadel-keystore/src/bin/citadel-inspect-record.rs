//! Inspect a dual-provider candidate using an existing custody key and snapshot.
use citadel_core::StateEnforcer;
use citadel_keystore::{
    record_inspection::{self, InspectionInput},
    InMemoryAuditSink, Keystore, LinuxFileRootKeyProvider,
};
use std::{io::Read, path::Path, sync::Arc};
use tokio::sync::RwLock;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        return Err("usage: citadel-inspect-record ROOT_KEY_FILE KEY_SNAPSHOT_DIRECTORY < TRUSTED_INPUT_JSON".into());
    }
    let provider = LinuxFileRootKeyProvider::open(&args[0])?;
    let directory = Path::new(&args[1]);
    let mut raw = Vec::new();
    std::io::stdin()
        .take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > 8 * 1024 * 1024 {
        return Err("oversize inspection input".into());
    }
    let input: InspectionInput = serde_json::from_slice(&raw)?;
    let storage = record_inspection::load_snapshot(directory)?;
    let enforcer = Arc::new(RwLock::new(StateEnforcer::new()));
    let keystore =
        Keystore::with_root_key_provider(storage, Arc::new(InMemoryAuditSink::new()), &provider)?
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
