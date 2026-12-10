// SPDX-License-Identifier: AGPL-3.0-or-later
use citadel_keystore::DeviceRootProvider;
use std::{path::Path, sync::Arc};

pub(crate) fn configured() -> Result<Option<Arc<DeviceRootProvider>>, String> {
    if std::env::var("CITADEL_PROFILE").as_deref() != Ok("device-root") {
        if ["CITADEL_DEVICE_CONFIG", "CITADEL_DEVICE_HELPER"]
            .iter()
            .any(|k| std::env::var_os(k).is_some())
        {
            return Err("device configuration requires CITADEL_PROFILE=device-root".into());
        }
        return Ok(None);
    }
    if !cfg!(target_os = "linux") || cfg!(feature = "fips") {
        return Err("device-root requires a Linux build outside the FIPS feature profile".into());
    }
    for key in [
        "CITADEL_MASTER_KEY",
        "CITADEL_ROOT_KEY_FILE",
        "CITADEL_ALLOW_PLAINTEXT_KEYS",
        "CITADEL_ALLOW_FLAT_DEKS",
        "CITADEL_API_KEY",
    ] {
        if std::env::var_os(key).is_some() {
            return Err(format!("{key} conflicts with device-root"));
        }
    }
    if std::env::var("CITADEL_ENV").as_deref() == Ok("development")
        || !matches!(
            std::env::var("CITADEL_REPLAY_STORE").as_deref(),
            Ok("file" | "redis")
        )
    {
        return Err(
            "device-root requires a persistent replay store and a non-development environment"
                .into(),
        );
    }
    let helper = std::env::var_os("CITADEL_DEVICE_HELPER").ok_or("missing device helper")?;
    let config = std::env::var_os("CITADEL_DEVICE_CONFIG").ok_or("missing device config")?;
    Ok(Some(Arc::new(DeviceRootProvider::open(
        Path::new(&helper),
        Path::new(&config),
    )?)))
}
