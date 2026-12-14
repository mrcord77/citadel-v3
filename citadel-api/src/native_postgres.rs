//! Explicit, bounded HTTP admission for the software native PostgreSQL store.
use super::*;
use std::io;

pub(super) fn selected() -> io::Result<bool> {
    match std::env::var("CITADEL_NATIVE_STORE") {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "file" => Ok(false),
        Ok(value) if value == "postgres" && cfg!(feature = "postgres-backend") => Ok(true),
        _ => Err(io::Error::other(
            "invalid or unavailable CITADEL_NATIVE_STORE",
        )),
    }
}

pub(super) fn validate() -> io::Result<bool> {
    let enabled = selected()?;
    if !enabled {
        return Ok(false);
    }
    if !cfg!(target_os = "linux")
        || cfg!(feature = "fips")
        || std::env::var("CITADEL_REPLAY_STORE").as_deref() != Ok("postgres")
        || !postgres_credentials()?
        || std::env::var("CITADEL_ENABLE_SCHEDULED_ROTATION").as_deref() == Ok("1")
        || std::env::var("CITADEL_SEED_DEMO").as_deref() == Ok("true")
        || std::env::var("CITADEL_PROFILE").is_ok_and(|value| !value.is_empty())
        || [
            "CITADEL_ALLOW_PLAINTEXT_KEYS",
            "CITADEL_ALLOW_FLAT_DEKS",
            "CITADEL_ROOT_KEY_FILE",
            "CITADEL_DEVICE_CONFIG",
            "CITADEL_DEVICE_HELPER",
            "CITADEL_KEM_BINDINGS",
            "CITADEL_KEK_BINDINGS",
            "CITADEL_RESOURCE_POLICY_PATH",
            "CITADEL_RESOURCE_POLICY_CHECKPOINT",
        ]
        .iter()
        .any(|name| std::env::var_os(name).is_some())
    {
        return Err(io::Error::other(
            "native PostgreSQL requires the bounded software profile and shared credentials/replay",
        ));
    }
    master()?;
    Ok(true)
}

fn master() -> io::Result<zeroize::Zeroizing<[u8; 32]>> {
    let text = zeroize::Zeroizing::new(
        std::env::var("CITADEL_MASTER_KEY")
            .map_err(|_| io::Error::other("native PostgreSQL requires the software master"))?,
    );
    let bytes = zeroize::Zeroizing::new(
        hex::decode(text.trim()).map_err(|_| io::Error::other("invalid software master"))?,
    );
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    if bytes.len() != key.len() {
        return Err(io::Error::other("invalid software master length"));
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

pub(super) fn open(directory: &std::path::Path) -> Arc<dyn StorageBackend> {
    #[cfg(feature = "postgres-backend")]
    {
        citadel_keystore::postgres_native::PostgresNativeStore::open(
            directory,
            *master().expect("native PostgreSQL software master unavailable"),
        )
        .expect("native PostgreSQL authority unavailable")
        .backend()
    }
    #[cfg(not(feature = "postgres-backend"))]
    {
        let _ = directory;
        panic!("native PostgreSQL requires postgres-backend")
    }
}

pub(super) fn initialize() -> io::Result<()> {
    if !validate()? {
        return Err(io::Error::other("native PostgreSQL selection required"));
    }
    #[cfg(feature = "postgres-backend")]
    {
        let directory = std::env::var_os("CITADEL_DATA_DIR")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| io::Error::other("explicit native replica directory required"))?;
        if !directory.is_absolute() || !directory.is_dir() {
            return Err(io::Error::other(
                "existing absolute replica directory required",
            ));
        }
        let keys = directory.join("keys");
        std::fs::create_dir_all(&keys)?;
        citadel_keystore::postgres_native::PostgresNativeStore::initialize(&keys, *master()?)
            .map_err(io::Error::other)
    }
    #[cfg(not(feature = "postgres-backend"))]
    Err(io::Error::other(
        "native PostgreSQL requires postgres-backend",
    ))
}

/// The enrolled profile exposes only operations whose authority is shared.
/// Reject unsupported operations before their handlers can create local ledgers.
pub(super) async fn guard(State(state): State<Shared>, request: Request, next: Next) -> Response {
    if !state.native_postgres {
        return next.run(request).await;
    }
    let route = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|route| route.as_str())
        .unwrap_or("");
    let method = request.method().as_str();
    let supported = matches!(
        (method, route),
        (
            "GET" | "HEAD",
            "/health" | "/api/auth/whoami" | "/api/auth/keys" | "/api/keys" | "/api/keys/:id",
        ) | (
            "GET" | "HEAD",
            "/api/v2/kms/keys/:id/versions"
                | "/api/v2/kms/keys/:id/versions/:version"
                | "/api/v2/kms/keys/:id/primary",
        ) | (
            "POST",
            "/api/auth/keys"
                | "/api/keys"
                | "/api/keys/:id/activate"
                | "/api/keys/:id/revoke"
                | "/api/v2/kms/keys/:id/rotate"
                | "/api/keys/:id/encrypt"
                | "/api/decrypt"
                | "/api/v1/keys/:id/records/:record_id/encrypt"
                | "/api/v1/records/:record_id/decrypt",
        ) | ("DELETE", "/api/auth/keys/:id")
    );
    if !supported || request.headers().contains_key("idempotency-key") {
        return (StatusCode::CONFLICT, Json(serde_json::json!({"error":"operation unavailable in the native PostgreSQL profile"}))).into_response();
    }
    next.run(request).await
}

/// Register a key learned from another replica using its current hierarchy.
pub(super) async fn refresh(state: &Shared, id: &KeyId) -> Result<(), Response> {
    if !state.native_postgres {
        return Ok(());
    }
    let key = state
        .keystore
        .get(id)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?;
    let domain = if key.key_type == KeyType::Root {
        None
    } else {
        Some(
            state
                .keystore
                .resolve_domain_for_key(id)
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?
                .to_string(),
        )
    };
    let mut enforcer = state.enforcer.write().await;
    if matches!(key.state, KeyState::Revoked | KeyState::Destroyed) {
        enforcer.revoke_key(id.as_str());
    } else {
        enforcer.register_key(id.to_string(), domain);
    }
    Ok(())
}
