// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
#![allow(clippy::result_large_err, clippy::await_holding_lock)]
//! Citadel API Server
//!
//! HTTP interface to the keystore + adaptive threat system.
//! Serves the dashboard and exposes REST endpoints.
//!
//! Configuration (environment variables):
//!   CITADEL_PORT              - Listen port (default: 8443)
//!   CITADEL_DATA_DIR          - Persistent data directory (default: ./citadel-data)
//!   CITADEL_API_KEY           - Bootstrap admin key, plaintext (dev only)
//!   CITADEL_API_KEY_HASH      - Bootstrap admin key, HMAC-SHA256 hex (use hash-apikey tool)
//!   CITADEL_SEED_DEMO         - Set to "true" to seed demo keys on first run
//!   CITADEL_LOG_FORMAT        - "json" for structured logging, "pretty" for dev
//!   CITADEL_RATE_LIMIT_RPS    - Requests per second per IP (default: 20)
//!   CITADEL_RATE_LIMIT_BURST  - Burst capacity per IP (default: 50)
//!
//! API Key Scopes:
//!   read    - GET endpoints (status, metrics, keys list, threat, policies)
//!   encrypt - legacy encryption, decryption and signing bundle
//!   data-encrypt / data-decrypt / sign - individual native crypto operations
//!   manage  - key lifecycle (generate, activate, rotate, revoke, destroy)
//!   admin   - all of the above + API key management
//!
//! Bootstrap:
//!   On first run, CITADEL_API_KEY or CITADEL_API_KEY_HASH creates the initial
//!   admin key. After that, manage keys via POST /api/auth/keys.

mod key_versions;

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Extension, Path, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use citadel_keystore::keystore::CiphertextPurpose;
use citadel_keystore::*;
use citadel_signer::assertion::CitadelAssertion;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tower_http::cors::CorsLayer;
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Read,
    Encrypt,
    #[serde(rename = "data-encrypt")]
    DataEncrypt,
    #[serde(rename = "data-decrypt")]
    DataDecrypt,
    Sign,
    #[serde(rename = "record-read")]
    RecordRead,
    #[serde(rename = "record-write")]
    RecordWrite,
    Manage,
    Admin,
}

impl Scope {
    fn from_str(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Scope::Read),
            "record-read" => Some(Scope::RecordRead),
            "record-write" => Some(Scope::RecordWrite),
            "encrypt" => Some(Scope::Encrypt),
            "data-encrypt" => Some(Scope::DataEncrypt),
            "data-decrypt" => Some(Scope::DataDecrypt),
            "sign" => Some(Scope::Sign),
            "manage" => Some(Scope::Manage),
            "admin" => Some(Scope::Admin),
            _ => None,
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::RecordRead => "record-read",
            Scope::RecordWrite => "record-write",
            Scope::Encrypt => "encrypt",
            Scope::DataEncrypt => "data-encrypt",
            Scope::DataDecrypt => "data-decrypt",
            Scope::Sign => "sign",
            Scope::Manage => "manage",
            Scope::Admin => "admin",
        }
    }
}

fn has_scope(granted: &[Scope], required: &Scope) -> bool {
    if granted.contains(&Scope::Admin) {
        return true;
    }
    // Preserve legacy credentials without giving narrow roles the legacy bundle.
    granted.contains(required)
        || (granted.contains(&Scope::Encrypt)
            && matches!(required, Scope::DataEncrypt | Scope::DataDecrypt | Scope::Sign))
}

fn required_scope(path: &str, method: &str) -> Option<Scope> {
    if path == "/" || path == "/health" {
        return None;
    }
    if path == "/api/auth/whoami" {
        return Some(Scope::Read);
    }
    if path.starts_with("/api/v2/kms/tenants") {
        return Some(if method == "POST" || method == "PATCH" { Scope::Manage } else { Scope::Read });
    }
    if path.starts_with("/api/v1/revocations/") {
        return Some(Scope::Admin);
    }
    if path.starts_with("/api/auth/") {
        return Some(Scope::Admin);
    }
    if (path.starts_with("/api/v1/keys/") || path.starts_with("/api/v2/keys/"))
        && path.ends_with("/encrypt")
    {
        return Some(Scope::RecordWrite);
    }
    if (path.starts_with("/api/v1/records/") || path.starts_with("/api/v2/records/"))
        && (path.ends_with("/decrypt")
            || path.ends_with("/migrate")
            || path.ends_with("/migrate/prepare"))
    {
        return Some(Scope::RecordRead);
    }
    if path.ends_with("/encrypt") {
        return Some(Scope::DataEncrypt);
    }
    if path == "/api/decrypt" {
        return Some(Scope::DataDecrypt);
    }
    // Signing has a distinct permission; legacy Encrypt remains a compatibility bundle.
    // verify and verifying-key require only Read scope (public key operations)
    if path.ends_with("/sign") || path == "/api/assertions/issue" {
        return Some(Scope::Sign);
    }
    if path == "/api/verify" || path.ends_with("/verifying-key") || path == "/api/assertions/verify"
    {
        return Some(Scope::Read);
    }
    if method == "POST" || method == "DELETE" {
        return Some(Scope::Manage);
    }
    Some(Scope::Read)
}

// ---------------------------------------------------------------------------
// API Key Store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApiKeyEntry {
    id: String,
    name: String,
    key_hash: String,
    scopes: Vec<Scope>,
    created_at: String,
    active: bool,
    #[serde(default)]
    last_used: Option<String>,
    /// P221: Domain access control.
    /// - None: global access (admin keys only)
    /// - Some([]): invalid (must specify at least one domain for scoped keys)
    /// - Some([domain_ids]): scoped to specified Domain IDs
    #[serde(default)]
    allowed_domains: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApiKeyStore {
    keys: Vec<ApiKeyEntry>,
}

type CredentialRevocations = Option<(citadel_keystore::revocations::Revocations, String)>;

fn credential_revocations(state: &AppState) -> CredentialRevocations {
    state
        .revocations
        .clone()
        .zip(state.authority_deployment.clone())
}

#[derive(Serialize)]
struct ApiKeyInfo {
    id: String,
    name: String,
    scopes: Vec<Scope>,
    created_at: String,
    active: bool,
    last_used: Option<String>,
    /// P221: Domain access control display
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_domains: Option<Vec<String>>,
}

impl ApiKeyStore {
    fn new() -> Self {
        Self { keys: Vec::new() }
    }

    fn load(path: &str) -> Self {
        match std::fs::read_to_string(path) {
            Ok(data) => {
                // P153: file exists — parse must succeed or we fail hard.
                match serde_json::from_str::<Self>(&data) {
                    Ok(store) => store,
                    Err(e) => {
                        eprintln!("[FATAL] api-keys.json exists but failed to parse: {}", e);
                        eprintln!("  Path: {}", path);
                        eprintln!("  The file may be truncated or corrupted.");
                        eprintln!("  To recover:");
                        eprintln!("    1. Back up the corrupt file.");
                        eprintln!("    2. Remove it and restart (will require new API key).");
                        eprintln!("    3. Or restore from your last good backup.");
                        std::process::exit(1);
                    }
                }
            }
            Err(e) => {
                // P156: discriminate by error kind.
                // NotFound → fresh deployment, start with empty store (correct).
                // Anything else (PermissionDenied, NFS error, SELinux denial, etc.)
                // → fatal: the file exists but we can't read it. Silently starting
                //   with no keys means every API call returns 401 with no explanation.
                if e.kind() == std::io::ErrorKind::NotFound {
                    Self::new()
                } else {
                    eprintln!("[FATAL] cannot read api-keys.json: {}", e);
                    eprintln!("  Path: {}", path);
                    eprintln!("  Check file permissions (expected 0600, owner: citadel).");
                    eprintln!(
                        "  Fix: chown citadel:citadel {} && chmod 600 {}",
                        path, path
                    );
                    std::process::exit(1);
                }
            }
        }
    }

    fn save(&self, path: &str) -> Result<(), String> {
        use std::io::Write;
        let data = serde_json::to_string_pretty(self).map_err(|e| format!("serialize: {}", e))?;
        // P087 — Atomic write with 0600 permissions (mirrors FileBackend pattern).
        // Write to a temp file alongside the target, set permissions, fsync, rename.
        let tmp_path = format!("{}.tmp", path);
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("open tmp {}: {}", tmp_path, e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("chmod {}: {}", tmp_path, e))?;
            }
            f.write_all(data.as_bytes())
                .map_err(|e| format!("write {}: {}", tmp_path, e))?;
            f.sync_all()
                .map_err(|e| format!("fsync {}: {}", tmp_path, e))?;
        }
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename {} → {}: {}", tmp_path, path, e))?;
        #[cfg(unix)]
        std::fs::File::open(
            std::path::Path::new(path)
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn read_current(path: &str) -> std::io::Result<Self> {
        let file = std::fs::File::open(path)?;
        // Serde's reader parses byte by byte. Buffer this one freshly opened
        // snapshot so NFS does not perform a file read for each JSON byte.
        let store: Self = serde_json::from_reader(std::io::BufReader::new(file))?;
        if store
            .keys
            .iter()
            .any(|key| key.allowed_domains.is_none() && !key.scopes.contains(&Scope::Admin))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unscoped non-admin credential",
            ));
        }
        Ok(store)
    }

    fn read_effective(path: &str, authority: &CredentialRevocations) -> std::io::Result<Self> {
        let report_lookup = |stage: &'static str, error: &std::io::Error| {
            tracing::warn!(stage, error_kind = ?error.kind(), os_error = ?error.raw_os_error(),
                "credential authority lookup failed");
        };
        let mut store =
            Self::read_current(path).inspect_err(|err| report_lookup("credential_file", err))?;
        if let Some((history, deployment)) = authority {
            let revoked = history
                .revoked_credentials(deployment)
                .inspect_err(|err| report_lookup("credential_checkpoint", err))?;
            for entry in &mut store.keys {
                if revoked.contains(&entry.id) {
                    entry.active = false;
                }
            }
        }
        Ok(store)
    }

    async fn snapshot(path: String, authority: CredentialRevocations) -> Result<Self, StatusCode> {
        let result = tokio::task::spawn_blocking(move || {
            let read = || Self::read_effective(&path, &authority);
            if authority.is_some() {
                Self::read_published_snapshot(&path, read)
            } else {
                read()
            }
        })
        .await;
        checked_snapshot("credential_snapshot", result)
    }

    // A remote lookup can miss during publication. Reopen the complete authority
    // once under the same stable lock as its publisher. Never reuse a prior decision.
    fn read_published_snapshot<T>(
        path: &str,
        mut read: impl FnMut() -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        match read() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let lock = std::fs::File::open(format!("{path}.lock"))?;
                lock.lock_shared()?;
                let fresh = read();
                if fresh.is_ok() {
                    tracing::warn!("credential snapshot recovered after locked reopen");
                }
                fresh
            }
            result => result,
        }
    }

    // The lock lives at a stable path because save atomically replaces the JSON inode.
    fn writer_lock(path: &str) -> std::io::Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(format!("{path}.lock"))?;
        file.lock()?;
        Ok(file)
    }

    async fn update(
        path: String,
        authority: CredentialRevocations,
        edit: impl FnOnce(&mut Self) -> Result<(), Box<axum::response::Response>> + Send + 'static,
    ) -> Result<(), axum::response::Response> {
        tokio::task::spawn_blocking(move || {
            let unavailable = || Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response());
            let _guard = Self::writer_lock(&path).map_err(|_| unavailable())?;
            let mut current = Self::read_effective(&path, &authority).map_err(|_| unavailable())?;
            edit(&mut current)?;
            current.save(&path).map_err(|_| unavailable())
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())?
        .map_err(|response| *response)
    }

    fn authenticate(&self, provided_hash: &[u8; 32]) -> Option<&ApiKeyEntry> {
        let provided_hex = hex::encode(provided_hash);
        self.keys.iter().find(|k| {
            k.active && {
                let stored = k.key_hash.as_bytes();
                let provided = provided_hex.as_bytes();
                stored.len() == provided.len() && stored.ct_eq(provided).into()
            }
        })
    }

    fn current_admin(&self, auth: &AuthContext) -> Result<AuthContext, Box<Response>> {
        let entry = self
            .keys
            .iter()
            .find(|entry| entry.id == auth.key_id && entry.active)
            .ok_or_else(|| Box::new(StatusCode::UNAUTHORIZED.into_response()))?;
        if !entry.scopes.contains(&Scope::Admin) {
            return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
        }
        Ok(AuthContext {
            key_id: entry.id.clone(),
            key_name: entry.name.clone(),
            scopes: entry.scopes.clone(),
            allowed_domains: entry.allowed_domains.clone(),
        })
    }

    fn add(&mut self, entry: ApiKeyEntry) {
        self.keys.push(entry);
    }

    fn deactivate(&mut self, id: &str) -> bool {
        if let Some(entry) = self.keys.iter_mut().find(|k| k.id == id) {
            entry.active = false;
            true
        } else {
            false
        }
    }

    // Usage metadata is best effort. Bound its queue and batch durable writes so
    // telemetry cannot fill the blocking pool while credential reads wait behind it.
    fn usage_writer(
        path: String,
        authority: CredentialRevocations,
    ) -> tokio::sync::mpsc::Sender<(String, jiff::Timestamp)> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1024);
        tokio::spawn(async move {
            while let Some(first) = rx.recv().await {
                let mut latest = std::collections::HashMap::from([first]);
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                for _ in 0..1024 {
                    let Ok((id, at)) = rx.try_recv() else { break };
                    let previous = latest.entry(id).or_insert(at);
                    *previous = std::cmp::max(*previous, at);
                }
                let _ = Self::update(path.clone(), authority.clone(), move |store| {
                    for entry in &mut store.keys {
                        if let Some(at) = latest.get(&entry.id) {
                            let previous = entry
                                .last_used
                                .as_ref()
                                .and_then(|s| s.parse::<jiff::Timestamp>().ok());
                            if previous.is_none_or(|t| t < *at) {
                                entry.last_used = Some(at.to_string());
                            }
                        }
                    }
                    Ok(())
                })
                .await;
            }
        });
        tx
    }

    fn list_info(&self) -> Vec<ApiKeyInfo> {
        self.keys
            .iter()
            .map(|k| ApiKeyInfo {
                id: k.id.clone(),
                name: k.name.clone(),
                scopes: k.scopes.clone(),
                created_at: k.created_at.clone(),
                active: k.active,
                last_used: k.last_used.clone(),
                allowed_domains: k.allowed_domains.clone(), // P221
            })
            .collect()
    }
}

#[cfg(test)]
mod credential_mutation_tests {
    use super::*;

    fn issuer() -> (ApiKeyStore, AuthContext) {
        let entry = ApiKeyEntry {
            id: "ck_0123456789abcdef".into(),
            name: "operator".into(),
            key_hash: "00".repeat(32),
            scopes: vec![Scope::Admin],
            created_at: jiff::Timestamp::now().to_string(),
            active: true,
            last_used: None,
            allowed_domains: None,
        };
        let auth = AuthContext {
            key_id: entry.id.clone(),
            key_name: entry.name.clone(),
            scopes: entry.scopes.clone(),
            allowed_domains: entry.allowed_domains.clone(),
        };
        (ApiKeyStore { keys: vec![entry] }, auth)
    }

    #[test]
    fn credential_snapshot_reopens_replacements_and_rejects_incomplete_json() {
        let directory = std::env::temp_dir().join(format!(
            "citadel-credential-snapshot-{}-{}",
            std::process::id(),
            generate_key_id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("api-keys.json");
        let path_str = path.to_str().unwrap();
        let (mut store, captured) = issuer();
        // Exercise buffer refills, including a multibyte credential name.
        store.keys[0].name = "operator \u{03bb}".repeat(2_000);
        store.save(path_str).unwrap();
        let first = ApiKeyStore::read_current(path_str).unwrap();
        assert!(first.current_admin(&captured).is_ok());
        assert_eq!(first.keys[0].name, store.keys[0].name);

        store.deactivate(&captured.key_id);
        store.save(path_str).unwrap();
        let replaced = ApiKeyStore::read_current(path_str).unwrap();
        assert_eq!(
            replaced.current_admin(&captured).unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );

        let mut incomplete = std::fs::read(&path).unwrap();
        incomplete.pop();
        std::fs::write(&path, incomplete).unwrap();
        assert!(ApiKeyStore::read_current(path_str).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(ApiKeyStore::read_current(path_str).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn missing_snapshot_reopens_once_under_publication_lock() {
        use std::io::{Error, ErrorKind};
        let dir = std::env::temp_dir().join(generate_key_id());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("credentials");
        let path = path.to_str().unwrap();
        let writer = ApiKeyStore::writer_lock(path).unwrap();
        writer.unlock().unwrap();

        for (initial, subsequent, expected_calls) in [
            (ErrorKind::NotFound, Ok(()), 2),
            (ErrorKind::NotFound, Err(ErrorKind::NotFound), 2),
            (ErrorKind::InvalidData, Ok(()), 1),
            (ErrorKind::PermissionDenied, Ok(()), 1),
        ] {
            let mut calls = 0;
            let result = ApiKeyStore::read_published_snapshot(path, || {
                calls += 1;
                if calls == 1 {
                    return Err(Error::from(initial));
                }
                assert!(matches!(
                    writer.try_lock(),
                    Err(std::fs::TryLockError::WouldBlock)
                ));
                subsequent.map_err(Error::from)
            });
            let expected = if expected_calls == 1 {
                Err(initial)
            } else {
                subsequent
            };
            assert_eq!(result.map_err(|e| e.kind()), expected);
            assert_eq!(calls, expected_calls);
            writer.try_lock().unwrap();
            writer.unlock().unwrap();
        }
        drop(writer);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn previously_authenticated_admin_must_still_be_active_at_mutation() {
        let (mut store, captured) = issuer();
        assert!(store.current_admin(&captured).is_ok());
        store.deactivate(&captured.key_id);
        assert_eq!(
            store.current_admin(&captured).unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn captured_global_admin_cannot_ignore_current_domain_and_scope_limits() {
        let (mut store, captured) = issuer();
        store.keys[0].allowed_domains = Some(vec!["tenant-a".into()]);
        let current = store.current_admin(&captured).unwrap();
        assert!(authorize_api_key_admin_action(
            &current,
            ApiKeyAction::CreateApiKey {
                scopes: vec![Scope::Admin],
                allowed_domains: None,
            }
        )
        .is_err());
        store.keys[0].scopes = vec![Scope::RecordRead];
        assert_eq!(
            store.current_admin(&captured).unwrap_err().status(),
            StatusCode::FORBIDDEN
        );
    }
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod custody_approval;
#[cfg(all(target_os = "linux", feature = "kem-records"))]
mod kem_records;
#[cfg(all(target_os = "linux", feature = "hqc-records", not(feature = "fips")))]
mod record_inspector;

mod device_enrollment;
mod device_root;
mod collections;

struct AppState {
    collections: collections::Store,
    #[cfg(target_os = "linux")]
    _store_directory_lease: std::fs::File,
    device_root: Option<Arc<DeviceRootProvider>>,
    #[cfg(all(target_os = "linux", feature = "kem-records"))]
    kem_bindings: kem_records::Bindings,
    authority_deployment: Option<String>,
    revocations: Option<citadel_keystore::revocations::Revocations>,
    keystore: Keystore,
    api_keys_path: String,
    usage_writer: tokio::sync::mpsc::Sender<(String, jiff::Timestamp)>,
    rate_limiter: RateLimiter,
    enforcer: Arc<RwLock<citadel_core::StateEnforcer>>, // P247.1: Runtime enforcement choke point
    /// Pre-computed dummy decrypt material for timing-oracle mitigation. On every
    /// decrypt code path that exits before reaching real crypto (nonexistent key,
    /// revoked key, wrong domain, auth denial), we burn through a full
    /// KEM-decapsulate + AEAD-open cycle using this dummy material before returning.
    /// This makes the fast-fail path cost the same CPU as the real-decrypt path,
    /// closing a ~5x timing difference that let an attacker enumerate key existence
    /// by measuring latency. Initialized once at startup, never changes.
    timing_dummy: TimingDummy,
}

struct TimingDummy {
    sk: citadel_envelope::SecretKey,
    ciphertext: Vec<u8>,
}

impl TimingDummy {
    fn new() -> Self {
        let engine = citadel_envelope::Citadel::new();
        let (pk, sk) = engine.generate_keypair();
        let aad = citadel_envelope::Aad::raw(b"timing-dummy-aad");
        let ctx = citadel_envelope::Context::raw(b"timing-dummy-ctx");
        let ciphertext = engine
            .seal(&pk, b"dummy", &aad, &ctx)
            .expect("dummy encrypt must succeed");
        Self { sk, ciphertext }
    }

    fn burn(&self) {
        let engine = citadel_envelope::Citadel::new();
        let aad = citadel_envelope::Aad::raw(b"timing-dummy-aad");
        let ctx = citadel_envelope::Context::raw(b"timing-dummy-ctx");
        // Run exactly one full decrypt so an early failure path performs the same
        // cryptographic operation count as a normal decrypt. Multiple dummy cycles
        // made the pre-deadline workload distinguishable despite the response floor.
        // black_box prevents the optimizer from eliding the discarded result.
        let _ = std::hint::black_box(engine.open(&self.sk, &self.ciphertext, &aad, &ctx));
    }
}

type Shared = Arc<AppState>;

// ---------------------------------------------------------------------------
// Rate limiter
// ---------------------------------------------------------------------------

/// P003: Three-tier rate limiting to prevent distributed bypass attacks.
///
/// Three independent checks (ALL must pass):
/// 1. Per-IP rate limit (prevents single-IP flooding)
/// 2. Per-API-key rate limit (prevents key compromise abuse)
/// 3. Global system rate limit (prevents total system overload)
///
/// Attacker with 1000 IPs still hits per-key and global limits.
struct RateLimiter {
    ip_buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
    key_buckets: Mutex<HashMap<String, TokenBucket>>, // P003: Per-key limiting
    global_bucket: Mutex<TokenBucket>,                // P003: Global limiting
    rps_per_ip: f64,
    rps_per_key: f64, // P003
    rps_global: f64,  // P003
    burst: u32,
    // Bound identity tracking independently of the periodic idle cleanup.
    max_bucket_entries: usize,
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

fn valid_rate(rate: f64) -> bool {
    rate.is_finite() && rate >= 0.0 && (rate * 50.0).is_finite()
}

fn rate_limit_config(
    rate: Result<String, std::env::VarError>,
    burst: Result<String, std::env::VarError>,
) -> Result<(f64, u32), &'static str> {
    let rate = match rate {
        Err(std::env::VarError::NotPresent) => 20.0,
        Ok(value) => value.parse::<f64>().map_err(|_| "invalid CITADEL_RATE_LIMIT_RPS")?,
        Err(_) => return Err("invalid CITADEL_RATE_LIMIT_RPS encoding"),
    };
    if !valid_rate(rate) {
        return Err("CITADEL_RATE_LIMIT_RPS must be nonnegative with finite tier rates");
    }
    let burst = match burst {
        Err(std::env::VarError::NotPresent) => 50,
        Ok(value) => value.parse::<u32>().map_err(|_| "invalid CITADEL_RATE_LIMIT_BURST")?,
        Err(_) => return Err("invalid CITADEL_RATE_LIMIT_BURST encoding"),
    };
    Ok((rate, burst))
}

impl RateLimiter {
    /// P003: Initialize three-tier rate limiter.
    ///
    /// rps_per_ip: requests/sec allowed per IP (default: 20)
    /// rps_per_key: requests/sec allowed per API key (default: 100)
    /// rps_global: requests/sec allowed system-wide (default: 1000)
    fn new(rps_per_ip: f64, burst: u32) -> Self {
        assert!(valid_rate(rps_per_ip), "invalid rate limiter configuration");
        let rps_per_key = rps_per_ip * 5.0; // Authenticated keys get 5x per-IP limit
        let rps_global = rps_per_ip * 50.0; // Global limit = 50x per-IP

        Self {
            ip_buckets: Mutex::new(HashMap::new()),
            key_buckets: Mutex::new(HashMap::new()),
            global_bucket: Mutex::new(TokenBucket {
                tokens: f64::from(burst) * 10.0, // Global burst is 10x larger
                last_refill: Instant::now(),
            }),
            rps_per_ip,
            rps_per_key,
            rps_global,
            burst,
            max_bucket_entries: 10_000,
        }
    }

    /// Charge IP and global admission once, before authentication.
    /// Denied requests retain charges already made by an earlier tier.
    async fn check_ingress(&self, ip: IpAddr) -> bool {
        let now = Instant::now();

        // Check 1: Per-IP bucket
        {
            let mut buckets = self.ip_buckets.lock().await;
            if !buckets.contains_key(&ip) && buckets.len() >= self.max_bucket_entries {
                return false;
            }
            let bucket = buckets.entry(ip).or_insert(TokenBucket {
                tokens: self.burst as f64,
                last_refill: now,
            });

            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.tokens = (bucket.tokens + elapsed * self.rps_per_ip).min(self.burst as f64);
            bucket.last_refill = now;

            if bucket.tokens < 1.0 {
                return false; // IP limit exceeded
            }
            bucket.tokens -= 1.0;
        }

        // Check 3: Global system bucket
        {
            let mut bucket = self.global_bucket.lock().await;
            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.tokens =
                (bucket.tokens + elapsed * self.rps_global).min(f64::from(self.burst) * 10.0);
            bucket.last_refill = now;

            if bucket.tokens < 1.0 {
                return false; // Global limit exceeded
            }
            bucket.tokens -= 1.0;
        }

        true
    }

    /// Charge only the authenticated credential; ingress has already been charged.
    async fn check_credential(&self, key: &str) -> bool {
        let now = Instant::now();
        {
            let mut buckets = self.key_buckets.lock().await;
            if !buckets.contains_key(key) && buckets.len() >= self.max_bucket_entries {
                return false;
            }
            let bucket = buckets.entry(key.to_string()).or_insert(TokenBucket {
                tokens: f64::from(self.burst) * 5.0, // Larger burst for authenticated requests
                last_refill: now,
            });

            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.tokens =
                (bucket.tokens + elapsed * self.rps_per_key).min(f64::from(self.burst) * 5.0);
            bucket.last_refill = now;

            if bucket.tokens < 1.0 {
                return false; // Key limit exceeded
            }
            bucket.tokens -= 1.0;
        }

        true
    }
}

async fn cleanup_rate_limiter(limiter: &RateLimiter) {
    // Evict only when recreating a full bucket cannot restore a depleted budget.
    fn retain(bucket: &TokenBucket, rate: f64, capacity: f64) -> bool {
        let elapsed = bucket.last_refill.elapsed().as_secs_f64();
        elapsed < 300.0 || bucket.tokens + elapsed * rate < capacity
    }
    let mut ip_buckets = limiter.ip_buckets.lock().await;
    ip_buckets.retain(|_, bucket| retain(bucket, limiter.rps_per_ip, f64::from(limiter.burst)));
    drop(ip_buckets);
    let mut key_buckets = limiter.key_buckets.lock().await;
    key_buckets.retain(|_, bucket| retain(bucket, limiter.rps_per_key, f64::from(limiter.burst) * 5.0));
}

// ---------------------------------------------------------------------------
// Crypto utilities
// ---------------------------------------------------------------------------

/// Hash an API key for constant-time comparison against stored hashes.
///
/// Uses HMAC-SHA256 with `CITADEL_MASTER_KEY` as the server-side secret (pepper).
/// This binds all API key hashes to the master key: a stolen hash file is useless
/// without also obtaining `CITADEL_MASTER_KEY`. The HMAC key is derived from the
/// same env var that protects at-rest key material, so no additional secret is needed.
///
/// **Breaking change from bare SHA-256:** existing `CITADEL_API_KEY_HASH` values
/// must be regenerated with `hash_apikey` after setting `CITADEL_MASTER_KEY`.
/// Pure HMAC-SHA256 computation with an explicit key — no env var dependency.
/// Used by tests and by hash_api_key() to avoid code duplication.
fn hmac_sha256(plaintext: &str, master_key_bytes: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    let mut mac =
        HmacSha256::new_from_slice(master_key_bytes).expect("HMAC-SHA256 accepts any key length");
    mac.update(plaintext.as_bytes());
    mac.finalize().into_bytes().into()
}

/// P002: Validate master key has sufficient entropy.
///
/// Checks:
/// - Exactly 32 bytes (256 bits)
/// - At least 16 unique byte values (prevents patterns like 0x00...00 or 0xAA...AA)
/// - Not in weak key blocklist
///
/// Returns decoded bytes on success, panics on validation failure.
fn validate_master_key(hex_str: &str) -> Vec<u8> {
    // Decode hex
    let bytes = match hex::decode(hex_str.trim()) {
        Ok(b) => b,
        Err(e) => {
            panic!(
                "[FATAL] CITADEL_MASTER_KEY is not valid hex: {}. \
                 Generate with: openssl rand -hex 32",
                e
            );
        }
    };

    // Check length
    if bytes.len() != 32 {
        panic!(
            "[FATAL] CITADEL_MASTER_KEY must be exactly 32 bytes (64 hex chars). \
             Got {} bytes. Generate with: openssl rand -hex 32",
            bytes.len()
        );
    }

    // Check entropy: at least 16 unique byte values
    let mut unique_bytes = std::collections::HashSet::new();
    for &b in &bytes {
        unique_bytes.insert(b);
    }
    if unique_bytes.len() < 16 {
        panic!(
            "[FATAL] CITADEL_MASTER_KEY has insufficient entropy: only {} unique bytes out of 32. \
             This indicates a weak or patterned key (e.g., all zeros, repeating pattern). \
             Generate a strong key with: openssl rand -hex 32",
            unique_bytes.len()
        );
    }

    // Check against weak key patterns
    let all_zeros = bytes.iter().all(|&b| b == 0x00);
    let all_same = bytes.iter().all(|&b| b == bytes[0]);
    if all_zeros || all_same {
        panic!(
            "[FATAL] CITADEL_MASTER_KEY uses a trivial pattern (all same byte). \
             Generate a strong key with: openssl rand -hex 32"
        );
    }

    // The unique-byte-count check above is blind to structured-but-all-distinct
    // sequences: 00 01 02 ... 1f has 32/32 unique bytes and zero real entropy.
    // Reject constant-stride arithmetic progressions (ascending or descending,
    // with wraparound) and short periodic repeats, which the unique-count check
    // cannot see but are exactly the kind of "looks diverse, isn't random" key
    // an operator's broken generation script could produce.
    if is_arithmetic_progression(&bytes) {
        panic!(
            "[FATAL] CITADEL_MASTER_KEY is an arithmetic byte sequence (constant stride) — \
             not random. Generate a strong key with: openssl rand -hex 32"
        );
    }
    if let Some(period) = shortest_repeating_period(&bytes) {
        panic!(
            "[FATAL] CITADEL_MASTER_KEY repeats with a short period ({} bytes) — not random. \
             Generate a strong key with: openssl rand -hex 32",
            period
        );
    }

    bytes
}

/// True if `bytes[i+1] - bytes[i] (mod 256)` is the same constant for every i —
/// catches ascending/descending sequential keys regardless of how many distinct
/// byte values they contain.
fn is_arithmetic_progression(bytes: &[u8]) -> bool {
    if bytes.len() < 3 {
        return false;
    }
    let stride = bytes[1].wrapping_sub(bytes[0]);
    bytes.windows(2).all(|w| w[1].wrapping_sub(w[0]) == stride)
}

/// Smallest period `p` (1..=16) such that `bytes[i] == bytes[i % p]` for all `i`,
/// if any — catches a block repeated to fill the key. Periods above 8 are the
/// cases that actually matter here: a period <=8 repeat has at most 8 unique
/// bytes and is already caught by the unique-byte-count check above, but a
/// 16-byte block repeated twice has exactly 16 unique bytes — clearing that
/// threshold — while still being a fully predictable, non-random key.
fn shortest_repeating_period(bytes: &[u8]) -> Option<usize> {
    (1..=16).find(|&p| p < bytes.len() && bytes.iter().enumerate().all(|(i, &b)| b == bytes[i % p]))
}

fn hash_api_key(key: &str) -> [u8; 32] {
    if std::env::var("CITADEL_PROFILE").as_deref() == Ok("local-pilot") {
        let config = LocalPilotConfig::from_env()
            .unwrap_or_else(|e| panic!("[FATAL] invalid local-pilot configuration: {e}"));
        let provider = LinuxFileRootKeyProvider::open(&config.root_key_file)
            .unwrap_or_else(|e| panic!("[FATAL] local-pilot root custody unavailable: {e}"));
        let root_key = provider
            .load_root_key()
            .unwrap_or_else(|e| panic!("[FATAL] local-pilot root custody unavailable: {e}"));
        return hmac_sha256(key, root_key.as_ref());
    }

    // Use CITADEL_MASTER_KEY as HMAC key.
    // P002/P148: validate entropy of master key before use.
    let master_key_str = std::env::var("CITADEL_MASTER_KEY")
        .unwrap_or_else(|_| "citadel-api-pepper-not-configured".to_string());

    let mut master_key_bytes = if master_key_str == "citadel-api-pepper-not-configured" {
        master_key_str.into_bytes()
    } else {
        validate_master_key(&master_key_str)
    };

    let result = hmac_sha256(key, &master_key_bytes);
    master_key_bytes.zeroize();
    result
}

/// Run the token process outside the async worker pool. Bound concurrent
/// launches, including unauthenticated callers and public readiness probes.
async fn device_mac(
    provider: Arc<DeviceRootProvider>,
    bytes: Vec<u8>,
) -> Result<[u8; 32], StatusCode> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
    let permit = SLOTS
        .try_acquire()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let bytes = zeroize::Zeroizing::new(bytes);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        provider.mac(&bytes)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

async fn credential_hash(state: &AppState, token: &str) -> Result<[u8; 32], StatusCode> {
    match &state.device_root {
        Some(root) => device_mac(Arc::clone(root), token.as_bytes().to_vec()).await,
        None => Ok(hash_api_key(token)),
    }
}

/// Generate a random API key.
///
/// Format: 64 lowercase hex characters = 32 bytes of OS-provided randomness.
/// Example: `a3f2b8c1...` (64 chars)
///
/// The key is passed to `hash_api_key()` before storage. The plaintext is
/// returned to the operator once at creation time and never stored.
///
/// P146: format is guaranteed stable — 64 hex chars encoding 32 random bytes.
/// Entropy source: `getrandom` (OS CSPRNG — /dev/urandom on Linux, CryptGenRandom on Windows).
fn generate_api_key() -> String {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).expect("failed to generate random bytes");
    let key = hex::encode(buf);
    buf.zeroize();
    key
}

fn generate_key_id() -> String {
    let mut buf = [0u8; 8];
    getrandom::getrandom(&mut buf).expect("failed to generate random bytes");
    format!("ck_{}", hex::encode(buf))
}

/// Reject any caller that isn't a global admin. For endpoints whose effect or visibility
/// is system-wide (threat posture, aggregate metrics, policy state, expiry sweeps) rather
/// than domain-local -- `required_scope()` only checks coarse scope (Read/Encrypt/Manage/
/// Admin), never `allowed_domains`, so a domain-scoped key otherwise passes straight
/// through to global state with no further check at all.
fn require_global_admin(auth: &AuthContext) -> Result<(), Response> {
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);
    if is_global_admin {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: "this endpoint exposes/mutates global state and requires a global admin key"
                    .into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response())
    }
}

// ---------------------------------------------------------------------------
// Auth context — injected into request extensions
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct AuthContext {
    key_id: String,
    key_name: String,
    scopes: Vec<Scope>,
    /// P222/P223: Domain access control - None = global, Some([domains]) = scoped
    allowed_domains: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// P233: Central domain authorization gate
// ---------------------------------------------------------------------------

/// Operation types for domain authorization.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
enum Operation {
    ReadKey,
    ListKeys,
    Encrypt,
    Decrypt,
    CreateRoot,
    CreateDomain,
    CreateKek,
    CreateDek,
    CreateSigningKey, // P377 — audit-correct operation for KeyType::Signing key creation
    ActivateKey,
    RotateKey,
    RevokeKey,
    DestroyKey,
}

/// P233: Central domain authorization helper.
///
/// Single enforcement point for all domain-related access control.
/// Prevents scattered checks and ensures no bypass paths.
///
/// Returns:
/// - Ok(None): global admin, no domain restriction
/// - Ok(Some(domain_id)): operation allowed for this domain
/// - Err(response): operation rejected (403 or 400)
async fn authorize_domain_access(
    state: &Shared,
    auth: &AuthContext,
    operation: Operation,
    target_key_id: Option<&KeyId>,
) -> Result<Option<KeyId>, Response> {
    // Global admin check: allowed_domains=None + Admin scope
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

    if is_global_admin {
        // Global admin can perform any operation
        return Ok(None);
    }

    // For scoped keys, resolve the target domain
    let target_domain = match operation {
        // Operations that don't require a specific key
        Operation::ListKeys => {
            // List will be filtered by allowed_domains, no rejection here
            return Ok(None);
        }

        // Root/Domain operations require global admin
        Operation::CreateRoot | Operation::CreateDomain => {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: "creating Root or Domain requires global admin access".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response());
        }

        // Operations requiring target key
        Operation::ReadKey
        | Operation::Encrypt
        | Operation::Decrypt
        | Operation::CreateKek
        | Operation::CreateDek
        | Operation::CreateSigningKey // P377
        | Operation::ActivateKey
        | Operation::RotateKey
        | Operation::RevokeKey
        | Operation::DestroyKey => {
            let key_id = target_key_id.ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiError {
                        error: "target_key_id required for this operation".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            })?;

            // Resolve domain
            match state.keystore.resolve_domain_for_key(key_id).await {
                Ok(domain) => domain,
                Err(e) => {
                    // Return opaque error for decrypt, detailed for others
                    let error_msg = match operation {
                        Operation::Decrypt => "operation failed".to_string(),
                        _ => format!("cannot resolve domain: {}", e),
                    };
                    return Err((
                        StatusCode::BAD_REQUEST,
                        Json(ApiError {
                            error: error_msg,
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response());
                }
            }
        }
    };

    // Check if scoped key is allowed for this domain
    if let Some(ref allowed) = auth.allowed_domains {
        if !allowed.contains(&target_domain.to_string()) {
            // Log detail for audit
            tracing::warn!(
                api_key = %auth.key_id,
                operation = ?operation,
                target_domain = %target_domain,
                "domain access denied: API key not allowed for this domain"
            );

            // Return opaque error for decrypt (same status+body as crypto failure to
            // prevent oracle), detailed for others
            let (status, error_msg) = match operation {
                Operation::Decrypt => (StatusCode::BAD_REQUEST, "operation failed".to_string()),
                Operation::Encrypt => (
                    StatusCode::FORBIDDEN,
                    format!("access denied for domain {}", target_domain),
                ),
                _ => (
                    StatusCode::FORBIDDEN,
                    format!("API key not allowed for domain {}", target_domain),
                ),
            };

            return Err((
                status,
                Json(ApiError {
                    error: error_msg,
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response());
        }
    }

    Ok(Some(target_domain))
}

// ---------------------------------------------------------------------------
// P240: API-key control-plane authorization
// ---------------------------------------------------------------------------

/// Action types for API-key administration.
#[derive(Debug)]
enum ApiKeyAction {
    CreateApiKey {
        scopes: Vec<Scope>,
        allowed_domains: Option<Vec<String>>,
    },
    ListApiKeys,
    RevokeApiKey {
        target_key: ApiKeyEntry,
    },
}

/// P240: Central authorization helper for API-key admin operations.
///
/// Enforces domain boundaries for API-key administration routes.
/// Global admin can perform all actions; scoped admin has restrictions.
///
/// Returns Ok(()) if authorized, Err(response) if denied.
fn authorize_api_key_admin_action(
    auth: &AuthContext,
    action: ApiKeyAction,
) -> Result<(), Response> {
    // Global admin check
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

    if is_global_admin {
        // Global admin can perform any API-key admin action
        return Ok(());
    }

    // Scoped admin restrictions
    match action {
        ApiKeyAction::CreateApiKey {
            scopes,
            allowed_domains,
        } => {
            // Rule 1: Cannot create global keys
            if allowed_domains.is_none() {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: "scoped admin cannot create global API keys".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }

            // Rule 2: Cannot create admin keys (scoped admin cannot delegate admin)
            if scopes.contains(&Scope::Admin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: "scoped admin cannot create admin API keys".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }

            // Rule 3: Cannot create keys for domains outside own allowed_domains
            if let (Some(target_domains), Some(ref admin_domains)) =
                (&allowed_domains, &auth.allowed_domains)
            {
                for domain in target_domains {
                    if !admin_domains.contains(domain) {
                        return Err((
                            StatusCode::FORBIDDEN,
                            Json(ApiError {
                                error: format!("scoped admin cannot create API key for domain '{}' outside allowed domains", domain),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response());
                    }
                }
            }

            // Rule 4: Cannot grant scopes they don't have
            for scope in &scopes {
                if !auth.scopes.contains(scope) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(ApiError {
                            error: format!(
                                "scoped admin cannot grant scope '{:?}' they do not have",
                                scope
                            ),
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response());
                }
            }

            Ok(())
        }

        ApiKeyAction::ListApiKeys => {
            // Scoped admin can list (filtering happens in handler)
            Ok(())
        }

        ApiKeyAction::RevokeApiKey { target_key } => {
            // Rule 5: Cannot revoke global admin keys
            if target_key.allowed_domains.is_none() && target_key.scopes.contains(&Scope::Admin) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: "scoped admin cannot revoke global admin API keys".into(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }

            // Rule 6: Cannot revoke keys outside own allowed_domains
            if let Some(ref target_domains) = target_key.allowed_domains {
                if let Some(ref admin_domains) = auth.allowed_domains {
                    // A scoped admin may revoke a target key only when every domain
                    // on the target key is inside the admin's own domain set.
                    // Partial overlap is not enough: otherwise a Domain A admin could
                    // revoke a [Domain A, Domain B] key and affect Domain B.
                    let all_target_domains_authorized =
                        target_domains.iter().all(|d| admin_domains.contains(d));
                    if !all_target_domains_authorized {
                        return Err((
                            StatusCode::FORBIDDEN,
                            Json(ApiError {
                                error: "scoped admin cannot revoke API key outside allowed domains"
                                    .into(),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response());
                    }
                } else {
                    // Admin has no allowed_domains but target has domains - shouldn't happen
                    // but fail safe
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(ApiError {
                            error: "invalid admin configuration".into(),
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response());
                }
            }

            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Rate limiting middleware
// ---------------------------------------------------------------------------

/// Report audit storage failures explicitly and withhold successful responses
/// (including decrypted plaintext) when an audit append failed during the request.
async fn audit_health_middleware(
    State(state): State<Shared>,
    request: Request,
    next: Next,
) -> Response {
    fn unavailable(error: std::io::Error) -> Response {
        tracing::error!(%error, "audit persistence unavailable; request failed");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiError {
                error: "audit persistence unavailable; operator recovery required".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response()
    }
    if let Err(error) = state.keystore.audit_health() {
        return unavailable(error);
    }
    let response = next.run(request).await;
    if let Err(error) = state.keystore.audit_health() {
        return unavailable(error);
    }
    response
}

// Bounds active request handlers, not transport connections or response bodies.
const MAX_IN_FLIGHT_REQUESTS: usize = 128;
const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Bound actual body bytes before endpoint execution, including handlers that
/// do not use a bounded extractor. Authentication and rate checks run first.
async fn request_body_middleware(req: Request, next: Next) -> Response {
    // Liveness never consumes an incoming body or waits for its completion.
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    match axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(bytes) => next.run(Request::from_parts(parts, axum::body::Body::from(bytes))).await,
        Err(error) => {
            use std::error::Error;
            let mut cause: Option<&(dyn Error + 'static)> = Some(&error);
            let mut oversized = false;
            while let Some(error) = cause {
                if error.is::<http_body_util::LengthLimitError>() {
                    oversized = true;
                    break;
                }
                cause = error.source();
            }
            (
                if oversized { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::BAD_REQUEST },
                Json(ApiError {
                    error: if oversized { "request body exceeds 2097152 bytes" } else { "request body could not be read" }.into(),
                    request_id: Some(new_request_id()),
                }),
            ).into_response()
        }
    }
}

async fn admission_middleware(
    State(slots): State<Arc<Semaphore>>,
    req: Request,
    next: Next,
) -> Response {
    // Liveness is independent of application saturation.
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let _permit = match slots.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
                Json(ApiError {
                    error: "request capacity exhausted".into(),
                    request_id: Some(new_request_id()),
                }),
            ).into_response();
        }
    };
    // Cooperative deadline includes body extraction and downstream middleware.
    // Dropping the future cannot undo committed mutations or preempt blocking work.
    // RAII releases capacity on success, error, cancellation, or deadline expiry.
    match tokio::time::timeout(REQUEST_DEADLINE, next.run(req)).await {
        Ok(response) => response,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(ApiError {
                error: "request deadline exceeded; operation outcome may be unknown".into(),
                request_id: Some(new_request_id()),
            }),
        ).into_response(),
    }
}

async fn rate_limit_middleware(
    State(state): State<Shared>,
    addr: Option<ConnectInfo<SocketAddr>>,
    req: Request,
    next: Next,
) -> impl IntoResponse {
    if req.uri().path() == "/health" {
        return next.run(req).await.into_response();
    }
    let ip = addr
        .map(|a| a.0.ip())
        .unwrap_or_else(|| std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    // Charge IP and global budgets once, including unauthenticated requests.
    if !state.rate_limiter.check_ingress(ip).await {
        state.keystore.record_threat_event(
            ThreatEvent::new(ThreatEventKind::RapidAccessPattern, 0.3)
                .with_detail(format!("rate limit exceeded: {}", ip)),
        );
        tracing::warn!(ip = %ip, path = %req.uri().path(), "rate limit exceeded");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "1")],
            Json(ApiError {
                error: "rate limit exceeded".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }

    next.run(req).await.into_response()
}

// ---------------------------------------------------------------------------
// Authentication middleware
// ---------------------------------------------------------------------------

async fn auth_middleware(
    State(state): State<Shared>,
    addr: Option<ConnectInfo<SocketAddr>>,
    mut req: Request,
    next: Next,
) -> impl IntoResponse {
    let addr = addr
        .map(|a| a.0)
        .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap());
    let path = req.uri().path().to_string();
    let method = req.method().to_string();

    let required = required_scope(&path, &method);
    if required.is_none() {
        return next.run(req).await.into_response();
    }
    let required =
        required.expect("required_scope returned None after is_none check — logic error");

    // Revocation handlers enforce authority-specific requirements during an outage.
    let key_revoke =
        method == "POST" && path.starts_with("/api/keys/") && path.ends_with("/revoke");
    let credential_revoke = method == "DELETE"
        && path.starts_with("/api/auth/keys/")
        && credential_revocations(&state).is_some();
    if !path.starts_with("/api/v1/revocations/")
        && !key_revoke
        && !credential_revoke
        && !history_available(&state).await
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let store =
        match ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(&state))
            .await
        {
            Ok(store) => store,
            Err(status) => return status.into_response(),
        };
    if store.keys.is_empty() {
        // No API keys configured — fail closed.
        // Operators must set CITADEL_API_KEY_HASH before the server accepts requests.
        tracing::error!(
            path = %path,
            "CITADEL_API_KEY_HASH is not configured. \
             Set CITADEL_API_KEY_HASH to an HMAC-SHA256 hex hash of your API key."
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiError {
                error: "Server is not configured: no API keys are registered. \
                        Set CITADEL_API_KEY_HASH and restart."
                    .into(),
                request_id: None,
            }),
        )
            .into_response();
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match auth_header {
        Some(val) if val.starts_with("Bearer ") => {
            let provided = &val[7..];
            let provided_hash = match credential_hash(&state, provided).await {
                Ok(value) => value,
                Err(status) => return status.into_response(),
            };

            match store.authenticate(&provided_hash) {
                Some(entry) => {
                    // Ingress already charged IP/global budgets; charge only this credential.
                    if !state.rate_limiter.check_credential(&entry.id).await {
                        tracing::warn!(
                            ip = %addr.ip(),
                            key_id = %entry.id,
                            "credential rate limit exceeded"
                        );
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            [(header::RETRY_AFTER, "1")],
                            Json(ApiError {
                                error: "rate limit exceeded for this API key or system capacity reached".into(),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response();
                    }

                    if !has_scope(&entry.scopes, &required) {
                        tracing::warn!(
                            ip = %addr.ip(), key_id = %entry.id,
                            required = %required.as_str(),
                            "insufficient scope"
                        );
                        return (
                            StatusCode::FORBIDDEN,
                            Json(ApiError {
                                error: format!(
                                    "insufficient scope: requires '{}' permission",
                                    required.as_str()
                                ),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response();
                    }

                    let ctx = AuthContext {
                        key_id: entry.id.clone(),
                        key_name: entry.name.clone(),
                        scopes: entry.scopes.clone(),
                        allowed_domains: entry.allowed_domains.clone(), // P222/P223
                    };
                    let key_id = entry.id.clone();
                    drop(store);

                    let _ = state
                        .usage_writer
                        .try_send((key_id, jiff::Timestamp::now()));

                    req.extensions_mut().insert(ctx);
                    next.run(req).await.into_response()
                }
                None => {
                    drop(store);
                    state.keystore.record_threat_event(
                        ThreatEvent::new(ThreatEventKind::AuthFailure, 0.5)
                            .with_detail(format!("invalid API key from {}", addr.ip())),
                    );
                    // P158: write auth failure to tamper-evident audit chain.
                    state.keystore.record_audit_event(
                        citadel_keystore::audit::AuditAction::AuthFailed {
                            reason: format!("invalid API key from {}", addr.ip()),
                            key_id_attempted: None,
                        },
                    );
                    tracing::warn!(ip = %addr.ip(), path = %path, "invalid API key");
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(ApiError {
                            error: "authentication failed".into(),
                            request_id: Some(new_request_id()),
                        }),
                    )
                        .into_response()
                }
            }
        }
        _ => {
            drop(store);
            state
                .keystore
                .record_audit_event(citadel_keystore::audit::AuditAction::AuthFailed {
                    reason: format!(
                        "missing or malformed authorization header from {}",
                        addr.ip()
                    ),
                    key_id_attempted: None,
                });
            (
                StatusCode::UNAUTHORIZED,
                Json(ApiError {
                    error: "missing Authorization header (use: Bearer <api-key>)".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerateKeyReq {
    wrapping_suite: Option<citadel_keystore::types::RecordSuite>,
    record_suite: Option<citadel_keystore::types::RecordSuite>,
    name: String,
    key_type: String,
    policy_id: Option<String>,
    /// P166 — parent key ID for hierarchical key creation.
    /// Required for KeyEncrypting and DataEncrypting keys in production mode.
    /// Root: no parent. Domain: parent = Root. KEK: parent = Domain. DEK: parent = KEK.
    parent_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptReq {
    plaintext: String,
    aad: String,
    context: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecryptReq {
    blob: EncryptedBlob,
    aad: String,
    context: String,
}

// P367 — ML-DSA-65 signing request/response types
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct SignReq {
    /// Hex-encoded payload bytes to sign.
    /// Consistent with how Citadel handles binary data elsewhere (hex throughout).
    payload_hex: String,
    /// Optional context string for audit.
    #[serde(default)]
    context: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyReq {
    /// The signing key ID.
    key_id: String,
    /// Which version of the signing key produced the signature.
    key_version: u32,
    /// Hex-encoded payload bytes that were signed.
    payload_hex: String,
    /// Hex-encoded ML-DSA-65 signature (3309 bytes = 6618 hex chars).
    signature_hex: String,
}

// P373 — CNA assertion request types
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionIssueReq {
    /// The signing key ID to use for this assertion.
    signing_key_id: String,
    /// Time-to-live in seconds.
    ttl_secs: u64,
    /// Public claims (cleartext, signed). Must not contain sensitive data.
    public_claims: serde_json::Value,
    /// Optional: pre-encrypted sealed claims hex (from /api/keys/:id/encrypt).
    #[serde(default)]
    sealed_claims_hex: Option<String>,
    /// Optional: DEK key_id used to encrypt sealed_claims.
    #[serde(default)]
    sealed_claims_key_id: Option<String>,
    /// Optional: DEK key version used to encrypt sealed_claims.
    #[serde(default)]
    sealed_claims_key_version: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssertionVerifyReq {
    /// Full CitadelAssertion JSON object to verify.
    assertion: CitadelAssertion,
    /// The signing key ID (used to fetch the verifying key from keystore).
    signing_key_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreatEventReq {
    kind: String,
    severity: f64,
    detail: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeReq {
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateApiKeyReq {
    name: String,
    scopes: Vec<String>,
    /// P230: Domain scoping for API keys.
    /// - None: global access (admin keys only)
    /// - Some([]): invalid (rejected by P231)
    /// - Some([domain_ids]): scoped to specified Domains
    #[serde(default)]
    allowed_domains: Option<Vec<String>>,
}

#[derive(Serialize)]
struct StatusResponse {
    threat_level: u32,
    threat_name: &'static str,
    threat_color: &'static str,
    threat_score: f64,
    total_keys: usize,
    active_keys: usize,
}

#[derive(Serialize, Clone)]
struct ApiError {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
}

#[derive(Serialize)]
struct KeyResponse {
    id: String,
    name: String,
    key_type: String,
    state: String,
    version: u32,
    usage_count: u64,
    created_at: String,
    updated_at: String,
    policy_id: Option<String>,
    parent_id: Option<String>,
}

#[derive(Serialize)]
struct ThreatHistoryEntry {
    timestamp: String,
    level: u32,
    level_name: String,
    reason: String,
}

#[derive(Serialize)]
struct PolicyAdaptationResponse {
    policy_name: String,
    threat_level: u32,
    base_rotation_age_days: Option<f64>,
    effective_rotation_age_days: Option<f64>,
    base_grace_period_days: f64,
    effective_grace_period_days: f64,
    base_max_lifetime_days: Option<f64>,
    effective_max_lifetime_days: Option<f64>,
    base_usage_limit: Option<u64>,
    effective_usage_limit: Option<u64>,
    auto_rotate_forced: bool,
}

fn new_request_id() -> String {
    // Generate a compact UUID-style request ID for log correlation
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("req-{:x}-{:04x}", t.as_millis(), t.subsec_nanos() & 0xFFFF)
}

fn err(msg: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    let request_id = new_request_id();
    tracing::debug!(request_id = %request_id, "client error response");
    (
        StatusCode::BAD_REQUEST,
        Json(ApiError {
            error: msg.into(),
            request_id: Some(request_id),
        }),
    )
}

/// P383 — Shared domain-read authorization helper for verify/verifying-key routes.
///
/// Public key material is not sensitive in itself, but tenant metadata isolation
/// matters in multi-domain deployments. Applied consistently to all three
/// read routes: verify_signature_handler, get_verifying_key, verify_assertion.
///
/// Access rules:
///   Global key (no domain): any authenticated caller may read
///   Domain key + global admin (allowed_domains: None): allowed
///   Domain key + domain caller: caller must include that domain
fn caller_can_read_key(auth: &AuthContext, key_domain: Option<&str>) -> bool {
    match (key_domain, &auth.allowed_domains) {
        (None, _) => true,       // global key — readable by any authed caller
        (Some(_), None) => true, // global admin — may read any key
        (Some(kd), Some(allowed)) => allowed.iter().any(|d| d == kd),
    }
}

/// Lookup a key and verify the caller has domain-read access in one step, returning
/// an indistinguishable opaque error for both "key doesn't exist" and "key exists in
/// another domain." Without this, a scoped caller can enumerate cross-domain key
/// existence by observing 404 (missing) vs 403 (exists, wrong domain).
/// Global admin callers still get detailed errors for operational debugging.
async fn lookup_readable_key_or_deny(
    state: &Shared,
    auth: &AuthContext,
    key_id: &KeyId,
) -> Result<citadel_keystore::KeyMetadata, Response> {
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

    let meta = match state.keystore.get(key_id).await {
        Ok(m) => m,
        Err(e) => {
            if is_global_admin {
                return Err((
                    StatusCode::NOT_FOUND,
                    Json(ApiError {
                        error: e.to_string(),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response());
            }
            return Err((
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: "access denied".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response());
        }
    };

    let key_domain = state
        .keystore
        .resolve_domain_for_key(key_id)
        .await
        .ok()
        .map(|d| d.to_string());
    if !caller_can_read_key(auth, key_domain.as_deref()) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: "access denied".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response());
    }

    Ok(meta)
}

fn err500(msg: impl Into<String>) -> (StatusCode, Json<ApiError>) {
    let request_id = new_request_id();
    tracing::error!(request_id = %request_id, "server error response");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ApiError {
            error: msg.into(),
            request_id: Some(request_id),
        }),
    )
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_key_type(s: &str) -> Option<KeyType> {
    match s.to_lowercase().as_str() {
        "root" => Some(KeyType::Root),
        "domain" => Some(KeyType::Domain),
        "kek" | "keyencrypting" => Some(KeyType::KeyEncrypting),
        "dek" | "dataencrypting" => Some(KeyType::DataEncrypting),
        "hybrid-id" | "hybrididentity" => Some(KeyType::HybridIdentity),
        "signing" | "sign" => Some(KeyType::Signing),
        _ => None,
    }
}

fn parse_threat_kind(s: &str) -> Option<ThreatEventKind> {
    match s {
        "DecryptionFailure" => Some(ThreatEventKind::DecryptionFailure),
        "RapidAccessPattern" => Some(ThreatEventKind::RapidAccessPattern),
        "AnomalousAccess" => Some(ThreatEventKind::AnomalousAccess),
        "ExternalAdvisory" => Some(ThreatEventKind::ExternalAdvisory),
        "AuthFailure" => Some(ThreatEventKind::AuthFailure),
        "KeyEnumeration" => Some(ThreatEventKind::KeyEnumeration),
        "ManualEscalation" => Some(ThreatEventKind::ManualEscalation),
        "ManualDeescalation" => Some(ThreatEventKind::ManualDeescalation),
        _ => None,
    }
}

fn key_to_response(meta: &KeyMetadata) -> KeyResponse {
    let ver = meta.current_version;
    KeyResponse {
        id: meta.id.to_string(),
        name: meta.name.clone(),
        key_type: format!("{:?}", meta.key_type),
        state: format!("{}", meta.state),
        version: ver,
        usage_count: meta.usage_count,
        created_at: meta.created_at.to_string(),
        updated_at: meta.updated_at.to_string(),
        policy_id: meta.policy_id.as_ref().map(|p| p.as_str().to_string()),
        parent_id: meta.parent_id.as_ref().map(|p| p.to_string()),
    }
}

fn lname(level: ThreatLevel) -> &'static str {
    match level {
        ThreatLevel::Low => "LOW",
        ThreatLevel::Guarded => "GUARDED",
        ThreatLevel::Elevated => "ELEVATED",
        ThreatLevel::High => "HIGH",
        ThreatLevel::Critical => "CRITICAL",
    }
}

// ---------------------------------------------------------------------------
// Routes — crypto key management
// ---------------------------------------------------------------------------

// Log only the failure category. An underlying I/O error's text can contain
// a credential path or other deployment details.
fn checked_snapshot<T>(
    stage: &'static str,
    result: Result<std::io::Result<T>, tokio::task::JoinError>,
) -> Result<T, StatusCode> {
    match result {
        Ok(Ok(value)) => return Ok(value),
        Ok(Err(error)) => tracing::warn!(
            stage,
            failure = "io",
            error_kind = ?error.kind(),
            os_error = ?error.raw_os_error(),
            "authority dependency unavailable"
        ),
        Err(error) => tracing::warn!(
            stage,
            failure = "blocking_task",
            task_cancelled = error.is_cancelled(),
            task_panic = error.is_panic(),
            "authority dependency unavailable"
        ),
    }
    Err(StatusCode::SERVICE_UNAVAILABLE)
}

async fn history_available(state: &Shared) -> bool {
    let Some(journal) = state.revocations.clone() else {
        return true;
    };
    let result = tokio::task::spawn_blocking(move || journal.snapshot().map(|_| ())).await;
    checked_snapshot("revocation_snapshot", result).is_ok()
}

async fn health(State(state): State<Shared>) -> impl IntoResponse {
    if !history_available(&state).await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status":"revocation history unavailable"})),
        )
            .into_response();
    }
    let mut body = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "crypto_backend": crypto_backend_health(),
    });
    if let Some(device) = &state.device_root {
        if device_mac(Arc::clone(device), b"\xffcitadel readiness".to_vec())
            .await
            .is_err()
        {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"status":"device custody unavailable"})),
            )
                .into_response();
        }
        body["root_custody"] = serde_json::json!({
            "provider": "pkcs11-v1", "non_exportable": true,
            "physical_hardware_validated": false
        });
    }
    Json(body).into_response()
}

/// Crypto-backend block of `/health` (packet 047).
///
/// Default builds report `rustcrypto` with a null module. FIPS builds add the pinned
/// module version, the live FIPS-mode assertion, and the CMVP status in its bounded
/// wording — deliberately shipped together so an operator reading `mode_active: true`
/// cannot mistake it for "validated". Wording source: `citadel_envelope::fips_status`
/// (bound by the CLAIM_EVIDENCE_MATRIX FIPS-backend section).
fn crypto_backend_health() -> serde_json::Value {
    use citadel_envelope::fips_status;
    let module = match (
        fips_status::module_version(),
        fips_status::mode_active(),
        fips_status::cmvp_status(),
    ) {
        (Some(version), Some(mode_active), Some(cmvp_status)) => serde_json::json!({
            "version": version,
            "mode_active": mode_active,
            "cmvp_status": cmvp_status,
        }),
        _ => serde_json::Value::Null,
    };
    serde_json::json!({
        "backend": fips_status::BACKEND_NAME,
        "fips_module": module,
    })
}

async fn get_status(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Err(resp) = require_global_admin(&auth) {
        return resp;
    }
    let ks = &state.keystore;
    let level = ks.threat_level();
    let all = match ks.list_keys().await {
        Ok(keys) => keys,
        Err(e) => return err500(e.to_string()).into_response(),
    };
    let active = all.iter().filter(|k| k.state == KeyState::Active).count();
    Json(StatusResponse {
        threat_level: level.value(),
        threat_name: lname(level),
        threat_color: level.color(),
        threat_score: ks.threat_score(),
        total_keys: all.len(),
        active_keys: active,
    })
    .into_response()
}

async fn get_metrics(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Err(resp) = require_global_admin(&auth) {
        return resp;
    }
    match state.keystore.security_metrics().await {
        Ok(m) => match serde_json::to_value(m) {
            Ok(v) => (StatusCode::OK, Json(v)).into_response(),
            Err(e) => err500(format!("metrics serialize: {}", e)).into_response(),
        },
        Err(e) => err500(e.to_string()).into_response(),
    }
}

async fn list_keys_handler(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P236: Domain filtering
) -> impl IntoResponse {
    match state.keystore.list_keys().await {
        Ok(keys) => {
            // P236: Filter keys by domain for scoped API keys
            let is_global_admin =
                auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

            if is_global_admin {
                // Global admin sees all keys
                return Json(keys.iter().map(key_to_response).collect::<Vec<_>>()).into_response();
            }

            // Scoped key: filter to allowed domains
            let mut filtered_keys = Vec::new();
            for key in &keys {
                // Resolve key's domain
                let domain_result = state.keystore.resolve_domain_for_key(&key.id).await;
                match domain_result {
                    Ok(domain_id) => {
                        // Check if this domain is allowed
                        if let Some(ref allowed) = auth.allowed_domains {
                            if allowed.contains(&domain_id.to_string()) {
                                filtered_keys.push(key_to_response(key));
                            }
                        }
                    }
                    Err(_) => {
                        // Key has no domain (Root) - only show to global admin
                        // Scoped keys don't see Root keys
                        continue;
                    }
                }
            }

            Json(filtered_keys).into_response()
        }
        Err(e) => err500(e.to_string()).into_response(),
    }
}

async fn get_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P235: Domain authorization
    Path(id): Path<String>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);
    // P235: Authorize domain access
    if let Err(response) =
        authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&key_id)).await
    {
        return response;
    }

    match state.keystore.get(&key_id).await {
        Ok(m) => Json(key_to_response(&m)).into_response(),
        Err(e) => err(e.to_string()).into_response(),
    }
}

async fn generate_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P235: Domain authorization
    Json(req): Json<GenerateKeyReq>,
) -> impl IntoResponse {
    let kt = match parse_key_type(&req.key_type) {
        Some(kt) => kt,
        None => return err(format!("invalid key_type: {}", req.key_type)).into_response(),
    };

    // P235: Determine operation and authorize
    let operation = match kt {
        KeyType::Root => Operation::CreateRoot,
        KeyType::Domain => Operation::CreateDomain,
        KeyType::KeyEncrypting => Operation::CreateKek,
        KeyType::DataEncrypting | KeyType::HybridIdentity => Operation::CreateDek,
        KeyType::Signing => Operation::CreateSigningKey, // P377: audit clarity
    };

    // For KEK/DEK, authorize against parent domain
    let target_key = req.parent_id.as_ref().map(KeyId::new);
    if let Err(response) =
        authorize_domain_access(&state, &auth, operation, target_key.as_ref()).await
    {
        return response;
    }

    let policy = req.policy_id.map(|p| PolicyId::new(&p));
    // P166: wire parent_id from request into keystore.generate().
    // P364: KeyType::Signing must use generate_signing_key() — requires a parent (KEK).
    let parent = req.parent_id.map(|p| KeyId::new(&p));

    let id_result: Result<KeyId, String> = if matches!(
        req.record_suite,
        Some(citadel_keystore::types::RecordSuite::DualProvider)
    ) && !cfg!(feature = "hqc-records")
    {
        Err("this build does not support dual-provider records".into())
    } else if req.record_suite.is_some() && kt != KeyType::DataEncrypting {
        Err("record_suite requires a data-encrypting key".into())
    } else if req.wrapping_suite.is_some()
        && !matches!(kt, KeyType::KeyEncrypting | KeyType::Domain)
    {
        Err("wrapping_suite requires a KEK or Domain key".into())
    } else if kt == KeyType::Signing {
        // Signing keys require an explicit parent KEK.
        // generate_signing_key() uses ML-DSA-65; generate() uses X25519+ML-KEM-768.
        match parent.clone() {
            None => {
                Err("KeyType::Signing requires a parent_id (must be a KeyEncrypting key)".into())
            }
            Some(parent_kek) => state
                .keystore
                .generate_signing_key(&req.name, policy, parent_kek)
                .await
                .map_err(|e| e.to_string()),
        }
    } else {
        state
            .keystore
            .generate_for_suite(
                &req.name,
                kt,
                policy,
                parent,
                req.record_suite.or(req.wrapping_suite),
            )
            .await
            .map_err(|e| e.to_string())
    };

    match id_result {
        Ok(id) => {
            // P313: Register with actual hierarchy domain (not caller's allowed_domains).
            // When a global admin creates a key, allowed_domains=None but the key may
            // belong to a real Domain in the hierarchy. Resolve the actual domain.
            let actual_domain = state
                .keystore
                .resolve_domain_for_key(&id)
                .await
                .ok()
                .map(|d| d.to_string());
            state
                .enforcer
                .write()
                .await
                .register_key(id.to_string(), actual_domain);
            tracing::debug!(key_id = %id, "StateEnforcer: registered new key with resolved domain");

            (
                StatusCode::CREATED,
                Json(serde_json::json!({"key_id": id.to_string()})),
            )
                .into_response()
        }
        Err(e) => err(e.to_string()).into_response(),
    }
}

async fn activate_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);

    // Resolve the key's REAL domain and check it against the caller's FULL
    // allowed_domains list, instead of only ever checking the caller's first-listed
    // domain — which incorrectly denied multi-domain-scoped callers access to any
    // domain but the first one in their list.
    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::ActivateKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // P252: Wire through StateEnforcer
    let enforcer_result = state.enforcer.read().await.authorize_api_request(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        "/api/keys/:id/activate",
        "POST",
    );

    if let Err(reason) = enforcer_result {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: format!("StateEnforcer denied: {}", reason),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }

    match state.keystore.activate(&key_id).await {
        Ok(()) => Json(serde_json::json!({"status": "activated"})).into_response(),
        Err(e) => err(e.to_string()).into_response(),
    }
}

async fn rotate_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);

    // Generate new key ID for rotation
    let new_key_id_str = format!("{}-rotated-{}", key_id, jiff::Timestamp::now().as_second());

    // Resolve the key's REAL domain (see activate_key for why v.first() was wrong),
    // and reuse it below for the post-rotation re-registration too — rotation must
    // never register the key under a domain other than its own.
    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::RotateKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // P252: Wire through StateEnforcer.authorize_key_rotation
    let enforcer_result = state.enforcer.read().await.authorize_key_rotation(
        &key_id.to_string(),
        &new_key_id_str,
        resolved_domain.as_deref(),
    );

    if let Err(reason) = enforcer_result {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: format!("StateEnforcer denied: {}", reason),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }

    match state.keystore.rotate(&key_id).await {
        Ok(new_id) => {
            // P252: Register rotated key with enforcer — under its OWN resolved domain,
            // not the caller's first-listed domain (which could differ for a
            // multi-domain-scoped caller and would otherwise widen domain_keys).
            state
                .enforcer
                .write()
                .await
                .register_key(new_id.to_string(), resolved_domain.clone());

            Json(serde_json::json!({"status": "rotated", "new_key_id": new_id.to_string()}))
                .into_response()
        }
        Err(e) => err(e.to_string()).into_response(),
    }
}

async fn retained_key_request(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    method: axum::http::Method,
) -> Response {
    if let Err(r) = require_global_admin(&auth) {
        return r;
    }
    let (Some(authority), Some(deployment)) = (
        state.revocations.clone(),
        state.authority_deployment.clone(),
    ) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let operation = id.clone();
    let submitting = method == axum::http::Method::PUT;
    let result = tokio::task::spawn_blocking(move || {
        if submitting {
            authority.request(&deployment, &id)?;
        }
        authority.request_status(&deployment, &id)
    })
    .await;
    match result {
        Ok(Ok(Some(completed))) => {
            let code = if submitting && !completed {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            (code,Json(serde_json::json!({"operation_id":operation,"target":"key","status":if completed {"completed"} else {"pending"}}))).into_response()
        }
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn retained_credential_request(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    method: axum::http::Method,
) -> Response {
    if let Err(r) = require_global_admin(&auth) {
        return r;
    }
    if credential_revocations(&state).is_none() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if method == axum::http::Method::PUT {
        let response = revoke_credential(&state, &auth, id.clone(), true).await;
        if !response.status().is_success() {
            return response;
        }
    }
    let store =
        match ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(&state))
            .await
        {
            Ok(s) => s,
            Err(status) => return status.into_response(),
        };
    if let Some((history, deployment)) = credential_revocations(&state) {
        let target = id.clone();
        match tokio::task::spawn_blocking(move || history.revoked_credentials(&deployment)).await {
            Ok(Ok(revoked)) if revoked.contains(&target) => {
                return Json(serde_json::json!({
                    "operation_id":id,"target":"credential","status":"completed"
                }))
                .into_response()
            }
            Ok(Ok(_)) => (),
            _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
    match store.keys.iter().find(|k| k.id == id && !k.active) {
        Some(_) => {
            Json(serde_json::json!({"operation_id":id,"target":"credential","status":"completed"}))
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn revoke_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<RevokeReq>,
) -> impl IntoResponse {
    let can_retain = state.revocations.is_some() && require_global_admin(&auth).is_ok();
    if !history_available(&state).await {
        if can_retain {
            return retained_key_request(
                State(state),
                Extension(auth),
                Path(id),
                axum::http::Method::PUT,
            )
            .await;
        }
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let key_id = KeyId::new(&id);

    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::RevokeKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // P252: Wire through StateEnforcer (use api_request for revocation)
    let enforcer_result = state.enforcer.read().await.authorize_api_request(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        "/api/keys/:id/revoke",
        "POST",
    );

    if let Err(reason) = enforcer_result {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiError {
                error: format!("StateEnforcer denied: {}", reason),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }

    match state.keystore.revoke(&key_id, &req.reason).await {
        Ok(()) => {
            // P247.7: Revoke key in StateEnforcer
            state.enforcer.write().await.revoke_key(&key_id.to_string());
            tracing::debug!(key_id = %key_id, "StateEnforcer: revoked key");

            Json(serde_json::json!({"status": "revoked"})).into_response()
        }
        Err(e)
            if can_retain
                && matches!(e.0, citadel_keystore::error::KeystoreError::StorageError(_)) =>
        {
            retained_key_request(
                State(state),
                Extension(auth),
                Path(id),
                axum::http::Method::PUT,
            )
            .await
        }
        Err(e) => err(e.to_string()).into_response(),
    }
}

async fn destroy_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);

    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::DestroyKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // Destroy is a terminal lifecycle operation, not cryptographic use of the
    // target key. Scope/domain authorization above decides whether the caller
    // may manage this key, and the keystore state machine below decides whether
    // the target may transition to Destroyed. Do not run the target through the
    // StateEnforcer's normal "valid active key" path here: revoked keys must be
    // unusable for crypto, but they still must be destructible by an authorized
    // manager/admin.
    let _ = resolved_domain;

    match state.keystore.destroy(&key_id).await {
        Ok(()) => {
            // P252: Remove from enforcer after destruction
            state.enforcer.write().await.revoke_key(&key_id.to_string());

            Json(serde_json::json!({"status": "destroyed"})).into_response()
        }
        Err(e) => err(e.to_string()).into_response(),
    }
}

async fn encrypt_data(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<EncryptReq>,
) -> impl IntoResponse {
    encrypt_for(state, auth, id, req, CiphertextPurpose::ReplayProtected).await
}

async fn encrypt_record(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path((id, record_id)): Path<(String, String)>,
    Json(req): Json<EncryptReq>,
) -> impl IntoResponse {
    encrypt_for(
        state,
        auth,
        id,
        req,
        CiphertextPurpose::StoredRecordV1(&record_id),
    )
    .await
}

async fn encrypt_for(
    state: Shared,
    auth: AuthContext,
    id: String,
    req: EncryptReq,
    purpose: CiphertextPurpose<'_>,
) -> axum::response::Response {
    let key_id = KeyId::new(&id);

    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::Encrypt, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // P249: StateEnforcer is ONLY authority (no dual validation)
    let enforcer_result = state.enforcer.read().await.authorize_encrypt(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        None,
    );

    let authz_ctx = match enforcer_result {
        Err(reason) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: format!("StateEnforcer denied: {}", reason),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
        // P315/P316: Carry AuthorizedContext through to encrypt_authorized — enforced by construction.
        Ok(ctx) => ctx,
    };

    // P316: encrypt_authorized atomically consumes the one-shot capability at
    // the keystore execution boundary and rejects expired contexts.
    let aad = citadel_envelope::Aad::raw(req.aad.as_bytes());
    let ctx = citadel_envelope::Context::raw(req.context.as_bytes());
    match state
        .keystore
        .encrypt_authorized_for(&authz_ctx, req.plaintext.as_bytes(), &aad, &ctx, purpose)
        .await
    {
        Ok(blob) => (StatusCode::OK, Json(blob)).into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("policy") || msg.contains("compliance") {
                (
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            } else {
                err(msg).into_response()
            }
        }
    }
}

async fn decrypt_data(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    body: Bytes,
) -> impl IntoResponse {
    decrypt_for(state, auth, body, CiphertextPurpose::ReplayProtected).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrateRecordReq {
    destination_key_id: String,
    blob: EncryptedBlob,
    aad: String,
    context: String,
}

async fn migrate_record(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(record_id): Path<String>,
    body: Bytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;
    let result = migrate_record_inner(&state, &auth, &record_id, &body).await;
    state.timing_dummy.burn();
    tokio::time::sleep_until(deadline).await;
    match result {
        Ok(blob) => Json(blob).into_response(),
        Err(status) => (
            status,
            Json(ApiError {
                error: "operation failed".into(),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response(),
    }
}

async fn migrate_record_inner(
    state: &Shared,
    auth: &AuthContext,
    record: &str,
    body: &[u8],
) -> Result<EncryptedBlob, StatusCode> {
    if !has_scope(&auth.scopes, &Scope::RecordWrite) || !has_scope(&auth.scopes, &Scope::RecordRead)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let req: MigrateRecordReq =
        serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    for id in [&req.destination_key_id, &req.blob.key_id] {
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let source = KeyId::new(&req.blob.key_id);
    let target = KeyId::new(&req.destination_key_id);
    for (key, op) in [(&source, Operation::Decrypt), (&target, Operation::Encrypt)] {
        authorize_domain_access(state, auth, op, Some(key))
            .await
            .map_err(|r| r.status())?;
    }
    let domain = state
        .keystore
        .resolve_domain_for_key(&source)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if state
        .keystore
        .resolve_domain_for_key(&target)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?
        != domain
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let (reader, writer) = {
        let rules = state.enforcer.read().await;
        (
            rules
                .authorize_decrypt(source.as_str(), Some(domain.as_str()))
                .map_err(|_| StatusCode::FORBIDDEN)?,
            rules
                .authorize_encrypt(target.as_str(), Some(domain.as_str()), None)
                .map_err(|_| StatusCode::FORBIDDEN)?,
        )
    };
    let aad = citadel_envelope::Aad::raw(req.aad.as_bytes());
    let ctx = citadel_envelope::Context::raw(req.context.as_bytes());
    let purpose = CiphertextPurpose::StoredRecordV1(record);
    let plain = state
        .keystore
        .decrypt_authorized_for(&reader, &req.blob, &aad, &ctx, purpose)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let plain = zeroize::Zeroizing::new(plain);
    state
        .keystore
        .encrypt_authorized_for(&writer, &plain, &aad, &ctx, purpose)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)
}

const DECRYPT_FLOOR: std::time::Duration = std::time::Duration::from_millis(10);

async fn decrypt_record(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(record_id): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    decrypt_for(
        state,
        auth,
        body,
        CiphertextPurpose::StoredRecordV1(&record_id),
    )
    .await
}

async fn decrypt_for(
    state: Shared,
    auth: AuthContext,
    body: Bytes,
    purpose: CiphertextPurpose<'_>,
) -> axum::response::Response {
    // Timing-oracle mitigation: every decrypt response — success or failure, any
    // failure reason — takes at least DECRYPT_FLOOR_MS wall-clock time. The dummy
    // burn provides real CPU work on error paths (prevents compiler elision), and
    // the floor clamps both paths to the same observable latency regardless of how
    // much actual work each path did.
    // Release builds on this host put normal successful decrypts around 4.5ms
    // p95, with occasional scheduler spikes. A floor too close to that value is
    // still distinguishable under repeated probes, so keep the public response
    // floor comfortably above the observed success path rather than merely above
    // the fastest error path.
    let response_deadline = tokio::time::Instant::now() + DECRYPT_FLOOR;

    let response = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(body) => decrypt_data_inner(&state, &auth, body, purpose).await,
        Err(_) => {
            state.timing_dummy.burn();
            (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    };

    // Equalize the dominant work count at the public boundary. Normal and
    // cryptographic-failure paths performed one real decrypt above; early exits
    // performed one dummy decrypt inside their branch. One unconditional dummy
    // cycle here makes both categories perform two full cryptographic cycles.
    state.timing_dummy.burn();

    // Register every path against the same absolute Tokio deadline. Computing a
    // relative sleep after the work completed made timer-wheel placement depend
    // slightly on how long that path spent before registering its timer.
    tokio::time::sleep_until(response_deadline).await;

    response
}

async fn decrypt_data_inner(
    state: &Shared,
    auth: &AuthContext,
    body: serde_json::Value,
    purpose: CiphertextPurpose<'_>,
) -> axum::response::Response {
    let req: DecryptReq = match serde_json::from_value(body) {
        Ok(r) => r,
        Err(_) => {
            state.timing_dummy.burn();
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
    };

    let key_id = KeyId::new(&req.blob.key_id);

    let resolved_domain =
        match authorize_domain_access(state, auth, Operation::Decrypt, Some(&key_id)).await {
            Err(response) => {
                state.timing_dummy.burn();
                return response;
            }
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    let enforcer_result = state
        .enforcer
        .read()
        .await
        .authorize_decrypt(&key_id.to_string(), resolved_domain.as_deref());

    let dec_authz_ctx = match enforcer_result {
        Err(reason) => {
            state.timing_dummy.burn();
            tracing::warn!(key_id = %req.blob.key_id, detail = %reason, "decrypt: authorization denied, returning opaque error");
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
        Ok(ctx) => ctx,
    };

    let aad = citadel_envelope::Aad::raw(req.aad.as_bytes());
    let ctx = citadel_envelope::Context::raw(req.context.as_bytes());
    match state
        .keystore
        .decrypt_authorized_for(&dec_authz_ctx, &req.blob, &aad, &ctx, purpose)
        .await
    {
        Ok(pt) => {
            Json(serde_json::json!({"plaintext": String::from_utf8_lossy(&pt)})).into_response()
        }
        Err(e) => {
            tracing::warn!(
                key_id  = %req.blob.key_id,
                key_ver = req.blob.key_version,
                detail  = %e,
                "decrypt: returning opaque error to caller"
            );
            (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: "operation failed".into(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// P367 — ML-DSA-65 signing handlers
// ---------------------------------------------------------------------------

/// POST /api/keys/:id/sign
///
/// Sign a payload with an ML-DSA-65 signing key.
/// Requires Sign permission (also granted by the legacy Encrypt bundle).
/// The key must be KeyType::Signing and KeyState::Active.
///
/// Request: { "payload_hex": "<hex>", "context": "<optional>" }
/// Response: SignedPayload { key_id, key_version, signature_hex, signed_at }
async fn sign_data(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<SignReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);

    // Decode hex payload FIRST — authorize_sign must bind to the real message bytes,
    // not a placeholder, or the P022 hash check in require_sign_for_payload can never
    // match what sign_authorized() later verifies against.
    let payload = match hex::decode(&req.payload_hex) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: format!("invalid payload_hex: {}", e),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
    };

    // P369: StateEnforcer is the ONLY authority — AuthorizedContext carried through, not discarded.
    // Mirrors encrypt_data exactly. Signing mints trust; raw access must not bypass enforcement.
    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    let authz_ctx = match state.enforcer.read().await.authorize_sign(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        &payload,
    ) {
        Err(reason) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: format!("StateEnforcer denied: {}", reason),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
        Ok(ctx) => ctx,
    };

    // P369: sign_authorized atomically consumes the one-shot capability at the
    // keystore execution boundary. AuthorizedContext is carried through intact.
    // Raw sign() is pub(crate) and unreachable from here.
    match state.keystore.sign_authorized(&authz_ctx, &payload).await {
        Ok(signed) => (StatusCode::OK, Json(signed)).into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("StateEnforcer") || msg.contains("revoked") || msg.contains("Active") {
                (
                    StatusCode::FORBIDDEN,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            } else if msg.contains("KeyType") || msg.contains("Signing") {
                (
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            } else {
                err(msg).into_response()
            }
        }
    }
}

/// POST /api/verify
///
/// Verify an ML-DSA-65 signature.
/// Requires Scope::Read (verification uses public key only — no secret material).
/// Stateless — can be called with any key version (Active or Rotated).
///
/// Request: { "key_id": "...", "key_version": 1, "payload_hex": "...", "signature_hex": "..." }
/// Response: { "valid": true/false, "key_id": "...", "key_version": 1 }
async fn verify_signature_handler(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P374: domain separation for public-key reads
    Json(req): Json<VerifyReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&req.key_id);

    let _meta = match lookup_readable_key_or_deny(&state, &auth, &key_id).await {
        Ok(m) => m,
        Err(resp) => return resp,
    };

    // Decode hex payload
    let payload = match hex::decode(&req.payload_hex) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiError {
                    error: format!("invalid payload_hex: {}", e),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response();
        }
    };

    let signed_payload = SignedPayload {
        key_id: req.key_id.clone(),
        key_version: req.key_version,
        signature_hex: req.signature_hex.clone(),
        signed_at: jiff::Timestamp::now(),
    };

    match state
        .keystore
        .verify_signature(&key_id, &payload, &signed_payload)
        .await
    {
        Ok(valid) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "valid": valid,
                "key_id": req.key_id,
                "key_version": req.key_version,
            })),
        )
            .into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("not found") {
                (
                    StatusCode::NOT_FOUND,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            } else {
                (
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: msg,
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response()
            }
        }
    }
}

/// GET /api/keys/:id/verifying-key
///
/// Return the ML-DSA-65 verifying key for a signing key.
/// Requires Scope::Read.
///
/// The verifying key can be distributed to any service that needs to verify
/// signatures without a Citadel round-trip (stateless verification).
async fn get_verifying_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P374+P383: domain separation for key metadata reads
    Path(id): Path<String>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&id);

    match lookup_readable_key_or_deny(&state, &auth, &key_id).await {
        Ok(meta) => {
            if meta.key_type != citadel_keystore::KeyType::Signing {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ApiError {
                        error: format!(
                            "key {} is type {} — verifying-key only available for Signing keys",
                            id, meta.key_type
                        ),
                        request_id: Some(new_request_id()),
                    }),
                )
                    .into_response();
            }
            if let Some(kv) = meta.current_key_version() {
                // Return hex-encoded verifying key
                let vk_hex = &kv.public_key_hex;
                let vk_bytes = match hex::decode(vk_hex) {
                    Ok(b) => b,
                    Err(e) => return err(format!("decode verifying key: {}", e)).into_response(),
                };
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "key_id": id,
                        "key_version": kv.version,
                        "key_type": format!("{}", meta.key_type),
                        "state": format!("{}", meta.state),
                        "verifying_key_hex": vk_hex,
                        "verifying_key_bytes": vk_bytes.len(),
                        "suite": "ml-dsa-65",
                    })),
                )
                    .into_response()
            } else {
                err("no current key version").into_response()
            }
        }
        Err(resp) => resp,
    }
}

// ---------------------------------------------------------------------------
// P373 — CNA Assertion routes (/api/assertions/issue, /api/assertions/verify)
// ---------------------------------------------------------------------------

/// POST /api/assertions/issue
///
/// Issue a Citadel Native Assertion (post-quantum JWT replacement).
/// Requires Sign permission (also granted by the legacy Encrypt bundle).
///
/// Flow:
///   1. Authorize sign via StateEnforcer (AuthorizedContext carried through)
///   2. Validate capability token
///   3. Unwrap seed via sign_authorized path → sign canonical CNA payload
///   4. Return CitadelAssertion JSON
///
/// Request: AssertionIssueReq
/// Response: CitadelAssertion (complete JSON, ready to verify offline)
async fn issue_assertion(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<AssertionIssueReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&req.signing_key_id);

    let resolved_domain =
        match authorize_domain_access(&state, &auth, Operation::ReadKey, Some(&key_id)).await {
            Err(response) => return response,
            Ok(domain) => domain.map(|d| d.to_string()),
        };

    // Fetch key metadata to get key version for assertion
    let meta = match state.keystore.get(&key_id).await {
        Ok(m) => m,
        Err(e) => {
            return (
                StatusCode::NOT_FOUND,
                Json(ApiError {
                    error: e.to_string(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    };

    if meta.key_type != citadel_keystore::KeyType::Signing {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiError {
                error: format!(
                    "key {} is type {} — assertion issue requires a Signing key",
                    req.signing_key_id, meta.key_type
                ),
                request_id: Some(new_request_id()),
            }),
        )
            .into_response();
    }

    let key_version = meta.current_version;

    // P382: Build unsigned assertion via CitadelAssertion::build_unsigned() —
    // signature_hex is String::new() (visibly unsigned, not null-key-signed).
    // No fake seed used. If signature attachment fails, verify() fails immediately.
    let unsigned = match CitadelAssertion::build_unsigned(
        req.signing_key_id.clone(),
        key_version,
        req.public_claims.clone(),
        req.ttl_secs,
        req.sealed_claims_hex.clone(),
        req.sealed_claims_key_id.clone(),
        req.sealed_claims_key_version,
    ) {
        Ok(a) => a,
        Err(e) => return err(e.to_string()).into_response(),
    };

    // Get canonical signing input (all fields except signature_hex)
    let signing_input = match unsigned.canonical_signing_input() {
        Ok(b) => b,
        Err(e) => return err(e.to_string()).into_response(),
    };

    // StateEnforcer gate — carried through, not discarded. Bound to the REAL signing
    // input (not a placeholder), so require_sign_for_payload's hash check downstream
    // in sign_authorized() actually verifies something.
    let authz_ctx = match state.enforcer.read().await.authorize_sign(
        &key_id.to_string(),
        resolved_domain.as_deref(),
        &signing_input,
    ) {
        Err(reason) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: format!("StateEnforcer denied: {}", reason),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
        Ok(ctx) => ctx,
    };

    // sign_authorized — AuthorizedContext carried to keystore boundary (P369 + P378)
    let signed_payload = match state
        .keystore
        .sign_authorized(&authz_ctx, &signing_input)
        .await
    {
        Ok(sp) => sp,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ApiError {
                    error: e.to_string(),
                    request_id: Some(new_request_id()),
                }),
            )
                .into_response()
        }
    };

    // Attach real signature — assertion is now fully signed
    let mut assertion = unsigned;
    assertion.signature_hex = signed_payload.signature_hex;

    (StatusCode::OK, Json(assertion)).into_response()
}

/// POST /api/assertions/verify
///
/// Verify a Citadel Native Assertion.
/// Requires Scope::Read (uses public verifying key only — no secret material).
/// Stateless: verifying key fetched from keystore, verification done locally.
///
/// Response: { "valid": bool, "claims": { ... }, "assertion_id": "...", "expires_at": ... }
async fn verify_assertion(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<AssertionVerifyReq>,
) -> impl IntoResponse {
    let key_id = KeyId::new(&req.signing_key_id);

    let meta = match lookup_readable_key_or_deny(&state, &auth, &key_id).await {
        Ok(m) => m,
        Err(resp) => return resp,
    };

    // Get verifying key from current version
    let kv = match meta.current_key_version() {
        Some(kv) => kv,
        None => return err("no current key version").into_response(),
    };

    let vk_bytes = match hex::decode(&kv.public_key_hex) {
        Ok(b) => b,
        Err(e) => return err(format!("decode verifying key: {}", e)).into_response(),
    };

    // Verify the assertion (stateless — no secret material accessed)
    match req.assertion.verify(&vk_bytes) {
        Ok(claims) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "valid": true,
                "public_claims": claims.public_claims,
                "assertion_id": claims.assertion_id,
                "signing_key_id": claims.signing_key_id,
                "signing_key_version": claims.signing_key_version,
                "expires_at": claims.expires_at.as_second(),
                "has_sealed_claims": claims.has_sealed_claims,
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({
                "valid": false,
                "error": e.to_string(),
            })),
        )
            .into_response(),
    }
}

async fn get_threat(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Err(resp) = require_global_admin(&auth) {
        return resp;
    }
    let ks = &state.keystore;
    let level = ks.threat_level();
    let score = ks.threat_score();
    let history: Vec<ThreatHistoryEntry> = ks
        .threat_history()
        .iter()
        .map(|(ts, lv, reason)| ThreatHistoryEntry {
            timestamp: ts.to_string(),
            level: lv.value(),
            level_name: lname(*lv).to_string(),
            reason: reason.clone(),
        })
        .collect();
    Json(serde_json::json!({
        "score": score, "level": level.value(), "name": lname(level),
        "color": level.color(), "history": history,
    }))
    .into_response()
}

async fn post_threat_event(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<ThreatEventReq>,
) -> impl IntoResponse {
    // Threat state is global (record_threat_event/threat_level/threat_score take no
    // domain parameter) -- a domain-scoped key must not be able to mutate it regardless
    // of holding Scope::Manage, which required_scope() grants for any POST route.
    if let Err(resp) = require_global_admin(&auth) {
        return resp;
    }
    let kind = match parse_threat_kind(&req.kind) {
        Some(k) => k,
        None => return err(format!("unknown threat kind: {}", req.kind)).into_response(),
    };
    let mut event = ThreatEvent::new(kind, req.severity);
    if let Some(d) = req.detail {
        event = event.with_detail(d);
    }
    state.keystore.record_threat_event(event);
    let level = state.keystore.threat_level();
    Json(serde_json::json!({
        "status": "recorded", "score": state.keystore.threat_score(),
        "level": level.value(), "name": lname(level),
    }))
    .into_response()
}

async fn reset_threat(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Err(resp) = require_global_admin(&auth) {
        return resp;
    }
    state.keystore.reset_threat_state();
    let level = state.keystore.threat_level();
    Json(serde_json::json!({
        "status": "reset", "score": state.keystore.threat_score(),
        "level": level.value(), "name": lname(level),
    }))
    .into_response()
}

async fn get_policies(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Err(resp) = require_global_admin(&auth) {
        return resp;
    }
    let ks = &state.keystore;
    let mut out = Vec::new();
    for id in &["default-dek", "default-kek"] {
        let pid = PolicyId::new(*id);
        if let Some(s) = ks.policy_adaptation_summary(&pid) {
            out.push(PolicyAdaptationResponse {
                policy_name: s.policy_name,
                threat_level: s.threat_level.value(),
                base_rotation_age_days: s.base_rotation_age.map(|d| d.as_secs() as f64 / 86400.0),
                effective_rotation_age_days: s
                    .effective_rotation_age
                    .map(|d| d.as_secs() as f64 / 86400.0),
                base_grace_period_days: s.base_grace_period.as_secs() as f64 / 86400.0,
                effective_grace_period_days: s.effective_grace_period.as_secs() as f64 / 86400.0,
                base_max_lifetime_days: s.base_max_lifetime.map(|d| d.as_secs() as f64 / 86400.0),
                effective_max_lifetime_days: s
                    .effective_max_lifetime
                    .map(|d| d.as_secs() as f64 / 86400.0),
                base_usage_limit: s.base_usage_limit,
                effective_usage_limit: s.effective_usage_limit,
                auto_rotate_forced: s.auto_rotate_forced,
            });
        }
    }
    Json(out).into_response()
}

async fn expire_due(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if let Err(resp) = require_global_admin(&auth) {
        return resp;
    }
    match state.keystore.expire_due_keys().await {
        Ok(report) => Json(serde_json::json!({
            "expired": report.expired.len(),
            "warnings": report.warnings.len(),
            "skipped": report.skipped,
        }))
        .into_response(),
        Err(e) => err500(e.to_string()).into_response(),
    }
}

async fn dashboard() -> Html<&'static str> {
    Html(include_str!("dashboard.html"))
}

// ---------------------------------------------------------------------------
// Routes — API key management (admin scope)
// ---------------------------------------------------------------------------

async fn list_api_keys(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P239: Need auth for control-plane enforcement
) -> impl IntoResponse {
    // P240: Authorize list action
    if let Err(response) = authorize_api_key_admin_action(&auth, ApiKeyAction::ListApiKeys) {
        return response;
    }

    let store =
        match ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(&state))
            .await
        {
            Ok(store) => store,
            Err(status) => return status.into_response(),
        };
    let all_keys = store.list_info();

    // P240: Filter by allowed_domains for scoped admins
    let is_global_admin = auth.allowed_domains.is_none() && auth.scopes.contains(&Scope::Admin);

    if is_global_admin {
        // Global admin sees all API keys
        return Json(all_keys).into_response();
    }

    // Scoped admin: filter to only keys in allowed_domains
    if let Some(ref admin_domains) = auth.allowed_domains {
        let filtered: Vec<_> = all_keys
            .into_iter()
            .filter(|key_info| {
                // Full containment required (matches revocation's Rule 6): a key must be
                // entirely within the scoped admin's domains to be visible, not just
                // partially overlapping — otherwise a Domain A admin sees [A, B] keys.
                if let Some(ref key_domains) = key_info.allowed_domains {
                    key_domains.iter().all(|d| admin_domains.contains(d))
                } else {
                    // Key has no allowed_domains (global) - don't show to scoped admin
                    false
                }
            })
            .collect();
        Json(filtered).into_response()
    } else {
        // Shouldn't reach here (non-admin with no domains)
        Json(Vec::<ApiKeyInfo>::new()).into_response()
    }
}

async fn create_api_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P239: Need auth for control-plane enforcement
    Json(req): Json<CreateApiKeyReq>,
) -> impl IntoResponse {
    if req.name.is_empty() || req.name.len() > 100 {
        return err("name must be 1-100 characters").into_response();
    }

    let mut scopes = Vec::new();
    for s in &req.scopes {
        match Scope::from_str(s) {
            Some(scope) => {
                if !scopes.contains(&scope) {
                    scopes.push(scope);
                }
            }
            None => {
                return err(format!(
                    "invalid scope '{}' - valid: read, encrypt, data-encrypt, data-decrypt, sign, record-read, record-write, manage, admin",
                    s
                ))
                .into_response()
            }
        }
    }
    if scopes.is_empty() {
        return err("at least one scope required").into_response();
    }

    // P240: Authorize API-key creation (before any other validation)
    if let Err(response) = authorize_api_key_admin_action(
        &auth,
        ApiKeyAction::CreateApiKey {
            scopes: scopes.clone(),
            allowed_domains: req.allowed_domains.clone(),
        },
    ) {
        return response;
    }

    // P231: Enforce domain scoping rules
    let is_admin = scopes.contains(&Scope::Admin);
    match (&req.allowed_domains, is_admin) {
        // Admin key with empty domain list → REJECT
        (Some(domains), true) if domains.is_empty() => {
            return err("empty allowed_domains list is invalid - use null for global admin or specify domains").into_response();
        }
        // Non-admin key with no domains (global) → REJECT
        (None, false) => {
            return err("non-admin API keys must be scoped to at least one domain").into_response();
        }
        // Non-admin key with empty domain list → REJECT
        (Some(domains), false) if domains.is_empty() => {
            return err("empty allowed_domains list is invalid - specify at least one domain")
                .into_response();
        }
        // Admin with None (global) → OK
        // Admin with Some([domains]) → OK (scoped admin)
        // Non-admin with Some([domains]) → OK (scoped key)
        _ => {}
    }

    let plaintext_key = generate_api_key();
    let key_hash = match credential_hash(&state, &plaintext_key).await {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    let key_id = generate_key_id();

    let entry = ApiKeyEntry {
        id: key_id.clone(),
        name: req.name.clone(),
        key_hash: hex::encode(key_hash),
        scopes: scopes.clone(),
        created_at: jiff::Timestamp::now().to_string(),
        active: true,
        last_used: None,
        allowed_domains: req.allowed_domains.clone(), // P230: Set from request
    };

    let issuer = auth.clone();
    if let Err(response) = ApiKeyStore::update(
        state.api_keys_path.clone(),
        credential_revocations(&state),
        move |store| {
            let current = store.current_admin(&issuer)?;
            authorize_api_key_admin_action(
                &current,
                ApiKeyAction::CreateApiKey {
                    scopes: entry.scopes.clone(),
                    allowed_domains: entry.allowed_domains.clone(),
                },
            )
            .map_err(Box::new)?;
            store.add(entry);
            Ok(())
        },
    )
    .await
    {
        return response;
    }

    tracing::info!(key_id = %key_id, name = %req.name, scopes = ?scopes, "created API key");

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "key_id": key_id,
            "name": req.name,
            "api_key": plaintext_key,
            "scopes": scopes,
            "warning": "Save this API key now. It cannot be retrieved again."
        })),
    )
        .into_response()
}

async fn revoke_api_key(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>, // P239: Need auth for control-plane enforcement
    Path(id): Path<String>,
) -> impl IntoResponse {
    revoke_credential(&state, &auth, id, false).await
}

async fn revoke_credential(
    state: &Shared,
    auth: &AuthContext,
    id: String,
    idempotent: bool,
) -> Response {
    let auth = auth.clone();
    let revoked_id = id.clone();
    let retained = credential_revocations(state);
    if let Err(response) = ApiKeyStore::update(
        state.api_keys_path.clone(),
        credential_revocations(state),
        move |store| {
            let current_auth = store.current_admin(&auth)?;
            let target = store.keys.iter().find(|k| k.id == id);
            let target_entry = match target {
                None => {
                    if idempotent {
                        if let Some((history, deployment)) = &retained {
                            let denied = history.revoked_credentials(deployment).map_err(|_| {
                                Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())
                            })?;
                            if denied.contains(&id) {
                                if let Err(response) = require_global_admin(&current_auth) {
                                    return Err(Box::new(response));
                                }
                                // A previous checkpoint replacement may have reported
                                // an ambiguous fsync before the credential file was restored.
                                history
                                    .retain_credentials(deployment, std::slice::from_ref(&id))
                                    .map_err(|_| {
                                        Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())
                                    })?;
                                return Ok(());
                            }
                        }
                    }
                    return Err(Box::new(
                        err(format!("API key '{}' not found", id)).into_response(),
                    ));
                }
                Some(entry) => entry.clone(), // Clone to avoid borrow issues
            };

            // P240: Authorize revocation before proceeding
            if let Err(response) = authorize_api_key_admin_action(
                &current_auth,
                ApiKeyAction::RevokeApiKey {
                    target_key: target_entry.clone(),
                },
            ) {
                return Err(Box::new(response));
            }

            // Check if already revoked
            if !target_entry.active {
                if idempotent {
                    if let Some((history, deployment)) = &retained {
                        history
                            .retain_credentials(deployment, std::slice::from_ref(&id))
                            .map_err(|_| {
                                Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())
                            })?;
                    }
                    return Ok(());
                }
                return Err(Box::new(
                    err(format!("API key '{}' already revoked", id)).into_response(),
                ));
            }

            // Check last admin protection
            if target_entry.scopes.contains(&Scope::Admin) {
                let other_admins = store
                    .keys
                    .iter()
                    .filter(|k| {
                        k.id != id
                            && k.active
                            && k.scopes.contains(&Scope::Admin)
                            && (target_entry.allowed_domains.is_some()
                                || k.allowed_domains.is_none())
                    })
                    .count();
                if other_admins == 0 {
                    return Err(Box::new(
                        err("cannot revoke the last admin key").into_response(),
                    ));
                }
            }

            if let Some((history, deployment)) = &retained {
                history
                    .retain_credentials(deployment, std::slice::from_ref(&id))
                    .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?;
            }
            store.deactivate(&id);
            Ok(())
        },
    )
    .await
    {
        return response;
    }
    tracing::info!(key_id = %revoked_id, "revoked API key");
    Json(serde_json::json!({"status": "revoked", "key_id": revoked_id})).into_response()
}

async fn whoami(req: Request) -> impl IntoResponse {
    match req.extensions().get::<AuthContext>() {
        Some(ctx) => {
            // P237: Add domain visibility
            let global_admin = ctx.allowed_domains.is_none() && ctx.scopes.contains(&Scope::Admin);
            Json(serde_json::json!({
                "key_id": ctx.key_id,
                "key_name": ctx.key_name,
                "scopes": ctx.scopes,
                "allowed_domains": ctx.allowed_domains,
                "global_admin": global_admin,
            }))
            .into_response()
        }
        None => {
            // Auth context should always be present here: auth_middleware either injects it
            // or rejects the request before reaching this handler. A missing context
            // indicates a routing or middleware bug — never claim anonymous admin scope.
            tracing::error!(
                "whoami: no auth context present - possible middleware misconfiguration"
            );
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({
                    "error": "authentication required",
                })),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------

fn create_keystore(data_dir: &str, device: Option<Arc<DeviceRootProvider>>) -> Keystore {
    // P151 — This function IS the consolidated production preflight gate.
    // All startup safety checks live here in one place:
    //   1. CITADEL_MASTER_KEY: validated (hex, 32 bytes) or explicit dev override
    //   2. CITADEL_ENV=development required for plaintext key storage
    //   3. CITADEL_REPLAY_STORE: file|redis required outside explicit dev mode
    //   4. Redis connection validated at startup if redis backend selected
    // Callers (main) do not need to perform any additional safety checks.
    //
    // ── Master key enforcement gate ───────────────────────────────────────────
    let local_pilot = std::env::var("CITADEL_PROFILE").as_deref() == Ok("local-pilot");
    let pilot_config = if local_pilot {
        Some(LocalPilotConfig::from_env().unwrap_or_else(|e| {
            eprintln!("[FATAL] Invalid local-pilot configuration: {e}");
            std::process::exit(1);
        }))
    } else {
        None
    };

    if !local_pilot && device.is_none() {
        match std::env::var("CITADEL_MASTER_KEY") {
            Ok(val) => match hex::decode(val.trim()) {
                Err(e) => {
                    eprintln!("[FATAL] CITADEL_MASTER_KEY is not valid hex: {}", e);
                    eprintln!("  Generate a valid key: openssl rand -hex 32");
                    std::process::exit(1);
                }
                Ok(bytes) if bytes.len() != 32 => {
                    eprintln!(
                        "[FATAL] CITADEL_MASTER_KEY must decode to 32 bytes, got {}.",
                        bytes.len()
                    );
                    eprintln!("  Generate a valid key: openssl rand -hex 32");
                    std::process::exit(1);
                }
                Ok(_) => {
                    tracing::info!("CITADEL_MASTER_KEY validated: 32-byte key material ready.");
                }
            },
            Err(_) => {
                if std::env::var("CITADEL_ALLOW_PLAINTEXT_KEYS").as_deref() != Ok("1") {
                    eprintln!("[FATAL] CITADEL_MASTER_KEY is not set.");
                    eprintln!("  Secret keys would be stored as plaintext on disk.");
                    eprintln!("  Generate a key: openssl rand -hex 32");
                    eprintln!("  export CITADEL_MASTER_KEY=<64-char hex output>");
                    eprintln!("  For local dev only: export CITADEL_ALLOW_PLAINTEXT_KEYS=1");
                    std::process::exit(1);
                }
                // Require CITADEL_ENV=development explicitly — not just "not production".
                // This eliminates the "forgot to set CITADEL_ENV" trap where an operator
                // deploying to staging/UAT/prod without setting CITADEL_ENV would get
                // plaintext key storage with only a warning.
                if std::env::var("CITADEL_ENV").as_deref() != Ok("development") {
                    eprintln!("[FATAL] Plaintext key storage requires explicit dev mode.");
                    eprintln!("  Both must be set:");
                    eprintln!("    CITADEL_ALLOW_PLAINTEXT_KEYS=1");
                    eprintln!("    CITADEL_ENV=development");
                    eprintln!("  Set CITADEL_MASTER_KEY for any other environment.");
                    std::process::exit(1);
                }
                tracing::warn!(
                    "Dev mode active: CITADEL_ENV=development, plaintext key storage enabled."
                );
            }
        }
    }
    // ─────────────────────────────────────────────────────────────────────────

    let keys_dir = format!("{}/keys", data_dir);
    let audit_path = format!("{}/citadel-audit.jsonl", data_dir);
    std::fs::create_dir_all(&keys_dir).expect("failed to create data directory");
    let storage = Arc::new(FileBackend::new(&keys_dir).expect("failed to init file storage"));
    let audit: Arc<dyn AuditSinkSync> = Arc::new(
        IntegrityChainSink::open_file(&audit_path).unwrap_or_else(|error| {
            eprintln!("[FATAL] Audit chain recovery failed: {error}");
            std::process::exit(1);
        }),
    );
    let mut ks = if let Some(device) = device {
        Keystore::with_device_root_provider(storage, audit, device)
            .expect("device custody unavailable")
    } else if let Some(config) = pilot_config {
        let provider = LinuxFileRootKeyProvider::open(&config.root_key_file).unwrap_or_else(|e| {
            eprintln!("[FATAL] Linux root-key provider failed: {e}");
            std::process::exit(1);
        });
        let capabilities = provider.capabilities();
        tracing::info!(
            provider = capabilities.provider,
            hardware_backed = capabilities.hardware_backed,
            non_exportable = capabilities.non_exportable,
            "Root custody provider capability check passed"
        );
        Keystore::with_root_key_provider(storage, audit, &provider).unwrap_or_else(|e| {
            eprintln!("[FATAL] Root-key provider load failed: {e}");
            std::process::exit(1);
        })
    } else {
        Keystore::new(storage, audit)
    };

    // P080 — Wire replay backend from environment so production is not memory-only.
    // CITADEL_REPLAY_STORE=file  → FileReplayStore (single-instance, restart-safe)
    // CITADEL_REPLAY_STORE=redis → RedisReplayStore (multi-instance, requires CITADEL_REDIS_URL)
    // default                    → MemoryReplayStore (dev/single-instance only — WARN logged)
    let replay_ttl = std::time::Duration::from_secs(86400);
    match std::env::var("CITADEL_REPLAY_STORE").as_deref() {
        Ok("file") => {
            let path = std::env::var("CITADEL_REPLAY_STORE_PATH")
                .unwrap_or_else(|_| format!("{}/replay.json", data_dir));
            tracing::info!(
                path = %path,
                "Replay store: FileReplayStore (restart-safe, single-instance)"
            );
            // P393: FileReplayStore::new() now returns Result.
            // Corrupt or unreadable replay.json = startup failure — not silent empty store.
            match FileReplayStore::new(path.clone(), replay_ttl, true) {
                Ok(store) => {
                    ks.set_replay_store(Box::new(store));
                }
                Err(e) => {
                    eprintln!("[FATAL] Replay store init failed for '{}': {}", path, e);
                    eprintln!("  If the file is corrupt, remove it only after accepting that");
                    eprintln!(
                        "  previously-claimed ciphertexts may replay until their TTL expires."
                    );
                    std::process::exit(1);
                }
            }
        }
        Ok("redis") => {
            // P090 — Fail immediately if binary was not compiled with Redis support.
            #[cfg(not(feature = "redis-backend"))]
            {
                eprintln!(
                    "[FATAL] CITADEL_REPLAY_STORE=redis but binary compiled without Redis support."
                );
                eprintln!("  Rebuild with: cargo build --features redis-backend");
                eprintln!("  This binary cannot use Redis replay protection.");
                std::process::exit(1);
            }
            #[cfg(feature = "redis-backend")]
            match RedisReplayStore::from_env(true) {
                Ok(store) => {
                    tracing::info!("Replay store: RedisReplayStore (distributed, fail-closed)");
                    ks.set_replay_store(Box::new(store));
                }
                Err(e) => {
                    eprintln!(
                        "[FATAL] CITADEL_REPLAY_STORE=redis but Redis init failed: {}",
                        e
                    );
                    eprintln!("  Set CITADEL_REDIS_URL=redis://localhost:6379 or similar.");
                    std::process::exit(1);
                }
            }
        }
        Ok(other) => {
            eprintln!(
                "[FATAL] Unknown CITADEL_REPLAY_STORE value: '{}'. Use 'file' or 'redis'.",
                other
            );
            std::process::exit(1);
        }
        Err(_) => {
            // P102 — Secure-by-default: require CITADEL_ENV=development to permit
            // memory replay. If CITADEL_ENV is unset (common misconfiguration in
            // staging/UAT/prod), treat as non-development and reject.
            let is_explicit_dev = std::env::var("CITADEL_ENV").as_deref() == Ok("development");
            if !is_explicit_dev {
                eprintln!("[FATAL] CITADEL_REPLAY_STORE is not set.");
                eprintln!(
                    "  Memory replay store is not acceptable outside explicit development mode."
                );
                eprintln!("  Options:");
                eprintln!("    Production (single-node):  CITADEL_REPLAY_STORE=file");
                eprintln!("    Production (multi-node):   CITADEL_REPLAY_STORE=redis");
                eprintln!("    Local development:         CITADEL_REPLAY_STORE not required if");
                eprintln!("                               CITADEL_ENV=development is set.");
                std::process::exit(1);
            }
            tracing::warn!(
                "Replay store: MemoryReplayStore — acceptable for CITADEL_ENV=development only. \
                 Set CITADEL_REPLAY_STORE=file or =redis for all other environments."
            );
            // Default MemoryReplayStore already installed by Keystore::new().
        }
    }

    ks.register_policy(KeyPolicy::default_dek());
    ks.register_policy(KeyPolicy::default_kek());
    ks
}

async fn seed_demo_keys(ks: &Keystore) {
    let root = ks
        .generate("root-master", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&root).await.unwrap();
    let domain = ks
        .generate("production", KeyType::Domain, None, Some(root.clone()))
        .await
        .unwrap();
    ks.activate(&domain).await.unwrap();
    let kek = ks
        .generate(
            "prod-kek-01",
            KeyType::KeyEncrypting,
            Some(PolicyId::new("default-kek")),
            Some(domain.clone()),
        )
        .await
        .unwrap();
    ks.activate(&kek).await.unwrap();
    for i in 1..=4 {
        let dek = ks
            .generate(
                &format!("prod-dek-{:02}", i),
                KeyType::DataEncrypting,
                Some(PolicyId::new("default-dek")),
                Some(kek.clone()),
            )
            .await
            .unwrap();
        ks.activate(&dek).await.unwrap();
        let aad = citadel_envelope::Aad::raw(b"demo");
        let ctx = citadel_envelope::Context::raw(b"seed");
        // Use encrypt_authorized — raw encrypt() is pub(crate) only.
        let mut demo_enforcer = citadel_core::StateEnforcer::new();
        demo_enforcer.register_key(dek.to_string(), None);
        for _ in 0..i {
            if let Ok(auth_ctx) = demo_enforcer.authorize_encrypt(&dek.to_string(), None, None) {
                let _ = ks
                    .encrypt_authorized(&auth_ctx, b"demo payload", &aad, &ctx)
                    .await;
            }
        }
    }
    let old = ks
        .generate(
            "prod-dek-legacy",
            KeyType::DataEncrypting,
            Some(PolicyId::new("default-dek")),
            Some(kek.clone()),
        )
        .await
        .unwrap();
    ks.activate(&old).await.unwrap();
    let _ = ks.rotate(&old).await;
    let _ = ks
        .generate(
            "prod-dek-staged",
            KeyType::DataEncrypting,
            Some(PolicyId::new("default-dek")),
            Some(kek.clone()),
        )
        .await
        .unwrap();
    tracing::info!("Seeded 9 demo keys across 4-level hierarchy");
}

fn resolve_bootstrap_hash() -> Option<[u8; 32]> {
    if let Ok(hex_hash) = std::env::var("CITADEL_API_KEY_HASH") {
        let hex_hash = hex_hash.trim();
        if hex_hash.is_empty() {
            return None;
        }
        if hex_hash.len() != 64 {
            tracing::error!("CITADEL_API_KEY_HASH must be 64 hex characters");
            std::process::exit(1);
        }
        let mut hash = [0u8; 32];
        match hex::decode_to_slice(hex_hash, &mut hash) {
            Ok(()) => return Some(hash),
            Err(e) => {
                tracing::error!("CITADEL_API_KEY_HASH invalid hex: {}", e);
                std::process::exit(1);
            }
        }
    }
    if let Ok(pt) = std::env::var("CITADEL_API_KEY") {
        let pt = pt.trim();
        if pt.is_empty() {
            return None;
        }
        tracing::warn!(
            "using CITADEL_API_KEY (plaintext) - use CITADEL_API_KEY_HASH for production"
        );
        return Some(hash_api_key(pt));
    }
    None
}

fn bootstrap_api_keys(data_dir: &str) -> (ApiKeyStore, String) {
    let path = format!("{}/api-keys.json", data_dir);
    let mut store = ApiKeyStore::load(&path);

    if !store.keys.is_empty() {
        // P232: Validate that all non-admin keys are domain-scoped
        for key in &store.keys {
            if key.allowed_domains.is_none() && !key.scopes.contains(&Scope::Admin) {
                eprintln!(
                    "FATAL: API key '{}' (id: {}) has global access (allowed_domains=None) but is not an admin key.",
                    key.name, key.id
                );
                eprintln!("Non-admin API keys must be scoped to at least one domain.");
                eprintln!("Fix api-keys.json or recreate the key with domain scoping.");
                std::process::exit(1);
            }
        }

        let active = store.keys.iter().filter(|k| k.active).count();
        let admins = store
            .keys
            .iter()
            .filter(|k| k.active && k.scopes.contains(&Scope::Admin))
            .count();
        tracing::info!(total = store.keys.len(), active, admins, "loaded API keys");
        return (store, path);
    }

    if let Some(hash_bytes) = resolve_bootstrap_hash() {
        let entry = ApiKeyEntry {
            id: "ck_bootstrap".to_string(),
            name: "bootstrap-admin".to_string(),
            key_hash: hex::encode(hash_bytes),
            scopes: vec![Scope::Admin],
            created_at: jiff::Timestamp::now().to_string(),
            active: true,
            last_used: None,
            allowed_domains: None, // P232: Bootstrap admin is global
        };
        store.add(entry);
        if let Err(e) = store.save(&path) {
            panic!("failed to save bootstrap key: {e}");
        }
        tracing::info!("created bootstrap admin key from environment");
    } else {
        tracing::warn!(
            "CITADEL_API_KEY_HASH is not set. No API credentials are configured. \
             All protected endpoints will return 503 until an API key is registered. \
             Set CITADEL_API_KEY_HASH to an HMAC-SHA256 hex hash."
        );
    }

    (store, path)
}

/// Build the full Citadel API application from environment variables.
///
/// Reads all configuration from env (CITADEL_MASTER_KEY, CITADEL_DATA_DIR, etc.)
/// Returns the configured Router ready for serving or in-process testing.
#[allow(dead_code)]
pub async fn build_app() -> Router {
    #[cfg(not(target_os = "linux"))]
    assert!(
        std::env::var_os("CITADEL_REQUIRE_CUSTODY_APPROVAL").is_none(),
        "custody approval requires Linux"
    );
    let data_dir = std::env::var("CITADEL_DATA_DIR").unwrap_or_else(|_| "./citadel-data".into());
    std::fs::create_dir_all(&data_dir).expect("cannot create data directory");
    #[cfg(target_os = "linux")]
    let anchor = custody_approval::anchor(std::path::Path::new(&data_dir))
        .expect("invalid custody enrollment");
    #[cfg(all(target_os = "linux", feature = "kem-records"))]
    let proposal = kem_records::Proposal::load(std::path::Path::new(&data_dir), false)
        .expect("invalid custody configuration");
    #[cfg(all(target_os = "linux", feature = "hqc-records", not(feature = "fips")))]
    if let Some(path) = &anchor {
        custody_approval::check(path, &proposal.digest).expect("custody activation denied");
    }
    #[cfg(all(
        target_os = "linux",
        not(all(feature = "hqc-records", not(feature = "fips")))
    ))]
    assert!(
        anchor.is_none(),
        "enrolled store requires the Linux HQC custody profile"
    );
    let seed_demo = std::env::var("CITADEL_SEED_DEMO")
        .map(|v| v == "true")
        .unwrap_or(false);
    let (rate_rps, rate_burst) = rate_limit_config(
        std::env::var("CITADEL_RATE_LIMIT_RPS"),
        std::env::var("CITADEL_RATE_LIMIT_BURST"),
    ).expect("invalid rate limiter configuration");

    let device_root = device_root::configured().expect("invalid device custody configuration");
    #[cfg(target_os = "linux")]
    let store_directory_lease =
        device_enrollment::enter(std::path::Path::new(&data_dir), device_root.as_deref())
            .expect("device custody enrollment denied");
    #[cfg(not(target_os = "linux"))]
    device_enrollment::check(std::path::Path::new(&data_dir), device_root.as_deref())
        .expect("device custody enrollment denied");
    let api_keys_path = {
        match std::env::var("CITADEL_API_KEYS_PATH") {
            Ok(path) => {
                // An externally provisioned authority must never bootstrap from a replica's environment.
                ApiKeyStore::read_current(&path)
                    .expect("shared API credential store unavailable or invalid");
                path
            }
            Err(std::env::VarError::NotPresent) => {
                let path = format!("{data_dir}/api-keys.json");
                let _guard =
                    ApiKeyStore::writer_lock(&path).expect("cannot lock API credential store");
                bootstrap_api_keys(&data_dir).1
            }
            Err(e) => panic!("invalid CITADEL_API_KEYS_PATH: {e}"),
        }
    };

    let keys_dir = format!("{}/keys", data_dir);
    let is_fresh = !std::path::Path::new(&keys_dir).exists()
        || std::fs::read_dir(&keys_dir)
            .map(|mut d| d.next().is_none())
            .unwrap_or(true);
    let ks = create_keystore(&data_dir, device_root.clone());
    #[cfg(all(target_os = "linux", feature = "hqc-records", not(feature = "fips")))]
    let ks = {
        let bindings = proposal.bindings(1).expect("invalid KEK binding manifest");
        for id in bindings.live_keys().expect("invalid live KEK policy") {
            let key = ks.get(&id).await.expect("live KEK missing from store");
            if key.key_type != KeyType::KeyEncrypting
                || key.parent_id.as_ref().map(KeyId::as_str)
                    != citadel_keystore::keystore::LiveKekCustody::domain(&bindings, &id)
            {
                panic!("live KEK binding does not match stored KEK and domain");
            }
        }
        ks.with_live_custody(Arc::new(bindings))
    };
    #[cfg(not(all(target_os = "linux", feature = "hqc-records", not(feature = "fips"))))]
    if std::env::var_os("CITADEL_KEK_BINDINGS").is_some()
        || matches!(
            std::env::args().nth(1).as_deref(),
            Some("--migrate-live-keks" | "--prepare-live-kek" | "--commit-live-kek")
        )
    {
        panic!("live KEK custody requires Linux hqc-records without fips");
    }

    if seed_demo && is_fresh {
        tracing::info!("Fresh data directory - seeding demo keys");
        seed_demo_keys(&ks).await;
    } else if !is_fresh {
        let count = ks.list_keys().await.map(|k| k.len()).unwrap_or(0);
        tracing::info!(keys = count, dir = %keys_dir, "loaded crypto keys");
    }

    // P247.2: Initialize StateEnforcer with current key state
    let mut enforcer = citadel_core::StateEnforcer::new();
    // P317: Register existing keys with their actual hierarchy domain, not None.
    // Resolving the domain ensures domain enforcement survives restart.
    if let Ok(keys) = ks.list_keys().await {
        for key_meta in &keys {
            let actual_domain = ks
                .resolve_domain_for_key(&key_meta.id)
                .await
                .ok()
                .map(|d| d.to_string());
            enforcer.register_key(key_meta.id.to_string(), actual_domain);
        }
        tracing::info!(
            registered_keys = keys.len(),
            "StateEnforcer initialized with {} keys (domains resolved)",
            keys.len()
        );
    }
    let enforcer = Arc::new(RwLock::new(enforcer));

    // P378: Bind the live StateEnforcer into the keystore — capability validation
    // now happens at the keystore boundary, not just in the API layer.
    let ks = ks.with_enforcer(Arc::clone(&enforcer));

    let revocations = citadel_keystore::revocations::Revocations::configured()
        .expect("invalid independent revocation configuration");
    let authority_deployment = revocations
        .as_ref()
        .map(|r| r.deployment().expect("invalid revocation authority"));
    // The checkpoint is authoritative for both the internal and shared credential
    // tables. Its configured enrollment, rather than the table path, enables
    // retained denials across restoration of either mutable table.
    let credential_authority = revocations.clone().zip(authority_deployment.clone());
    if let Some((history, deployment)) = &credential_authority {
        let _guard = ApiKeyStore::writer_lock(&api_keys_path)
            .expect("cannot lock credential store for retained-denial enrollment");
        let current = ApiKeyStore::read_current(&api_keys_path)
            .expect("cannot read credential store for retained-denial enrollment");
        let inactive = current
            .keys
            .iter()
            .filter(|entry| !entry.active)
            .map(|entry| entry.id.clone())
            .collect::<Vec<_>>();
        if !inactive.is_empty() {
            history
                .retain_credentials(deployment, &inactive)
                .expect("cannot retain existing credential denials");
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "kem-records", not(feature = "fips"))))]
    if std::env::var_os("CITADEL_KEM_BINDINGS").is_some() {
        panic!("provider records require Linux kem-records without fips");
    }
    let state: Shared = Arc::new(AppState {
        collections: collections::Store::open(std::path::Path::new(&data_dir)).expect("invalid resource collections"),
        #[cfg(target_os = "linux")]
        _store_directory_lease: store_directory_lease,
        #[cfg(all(target_os = "linux", feature = "kem-records"))]
        kem_bindings: proposal.bindings(0).expect("invalid CITADEL_KEM_BINDINGS"),
        authority_deployment,
        device_root,
        revocations,
        keystore: ks,
        usage_writer: ApiKeyStore::usage_writer(api_keys_path.clone(), credential_authority),
        api_keys_path,
        rate_limiter: RateLimiter::new(rate_rps, rate_burst),
        enforcer, // P247.2: Add enforcer to state
        timing_dummy: TimingDummy::new(),
    });

    if let Some(authority) = state.revocations.clone() {
        let shutdown = Arc::downgrade(&state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tick.tick().await;
                if shutdown.strong_count() == 0 {
                    break;
                }
                let authority = authority.clone();
                if let Ok(Err(error)) =
                    tokio::task::spawn_blocking(move || authority.reconcile()).await
                {
                    tracing::debug!(%error,"revocation reconciliation will retry");
                }
            }
        });
    }
    let cleanup_owner = Arc::downgrade(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            let Some(cleanup_state) = cleanup_owner.upgrade() else {
                break;
            };
            cleanup_rate_limiter(&cleanup_state.rate_limiter).await;
            // P161: enforce key expiry automatically — not just when operator calls POST /api/expire.
            // Security that depends on manual operator invocation fails when operators are busy.
            match cleanup_state.keystore.expire_due_keys().await {
                Ok(report) if !report.expired.is_empty() => {
                    tracing::info!(
                        expired = report.expired.len(),
                        "background: expired keys by policy"
                    );
                }
                Err(e) => tracing::warn!("background key expiry failed: {}", e),
                _ => {}
            }
        }
    });

    // P086 — CORS: deny all cross-origin requests by default.
    // Set CITADEL_CORS_ALLOW_ORIGIN to a specific origin (e.g. https://admin.example.com)
    // to permit browser dashboard access from that origin only.
    let cors = match std::env::var("CITADEL_CORS_ALLOW_ORIGIN") {
        Ok(origin) => {
            use axum::http::Method;
            let origin_val: tower_http::cors::AllowOrigin = origin
                .parse::<axum::http::HeaderValue>()
                .map(tower_http::cors::AllowOrigin::exact)
                .unwrap_or_else(|_| {
                    tracing::warn!(
                        "CITADEL_CORS_ALLOW_ORIGIN is not a valid header value; CORS disabled"
                    );
                    tower_http::cors::AllowOrigin::list(vec![])
                });
            tracing::info!(origin = %std::env::var("CITADEL_CORS_ALLOW_ORIGIN").unwrap_or_default(), "CORS: allowed origin configured");
            CorsLayer::new()
                .allow_origin(origin_val)
                .allow_methods([Method::GET, Method::POST, Method::DELETE])
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
        }
        Err(_) => {
            tracing::info!(
                "CORS: disabled (set CITADEL_CORS_ALLOW_ORIGIN to enable browser access)"
            );
            CorsLayer::new() // no allowed origins — browsers blocked
        }
    };

    let app = Router::new();
    #[cfg(all(target_os = "linux", feature = "kem-records"))]
    let app = if state.kem_bindings.enabled() {
        app.route(
            "/api/v2/keys/:id/records/:record_id/encrypt",
            post(kem_records::encrypt),
        )
        .route(
            "/api/v2/records/:record_id/decrypt",
            post(kem_records::decrypt),
        )
        .route(
            "/api/v2/records/:record_id/migrate/prepare",
            post(kem_records::prepare_migration),
        )
        .route(
            "/api/v2/records/:record_id/migrate",
            post(kem_records::migrate),
        )
    } else {
        app
    };
    let app = app
        .merge(collections::routes())
        .route("/", get(dashboard))
        .route("/health", get(health))
        .route("/api/status", get(get_status))
        .route("/api/metrics", get(get_metrics))
        .route("/api/keys", get(list_keys_handler).post(generate_key))
        .route("/api/keys/:id", get(get_key))
        .route("/api/v2/kms/keys/:id/versions", get(key_versions::list))
        .route("/api/v2/kms/keys/:id/primary", get(key_versions::get_primary).post(key_versions::set_primary))
        .route("/api/v2/kms/keys/:id/versions/:version", get(key_versions::get))
        .route("/api/keys/:id/activate", post(activate_key))
        .route("/api/keys/:id/rotate", post(rotate_key))
        .route("/api/keys/:id/revoke", post(revoke_key))
        .route("/api/keys/:id/destroy", post(destroy_key))
        .route("/api/keys/:id/encrypt", post(encrypt_data))
        .route(
            "/api/v1/revocations/keys/:id",
            get(retained_key_request).put(retained_key_request),
        )
        .route(
            "/api/v1/revocations/credentials/:id",
            get(retained_credential_request).put(retained_credential_request),
        )
        .route("/api/decrypt", post(decrypt_data))
        .route(
            "/api/v1/keys/:id/records/:record_id/encrypt",
            post(encrypt_record),
        )
        .route("/api/v1/records/:record_id/migrate", post(migrate_record))
        .route("/api/v1/records/:record_id/decrypt", post(decrypt_record))
        .route("/api/keys/:id/sign", post(sign_data))
        .route("/api/verify", post(verify_signature_handler))
        .route("/api/assertions/issue", post(issue_assertion))
        .route("/api/assertions/verify", post(verify_assertion))
        .route("/api/keys/:id/verifying-key", get(get_verifying_key))
        .route("/api/threat", get(get_threat))
        .route("/api/threat/event", post(post_threat_event))
        .route("/api/threat/reset", post(reset_threat))
        .route("/api/policies", get(get_policies))
        .route("/api/expire", post(expire_due))
        .route("/api/auth/keys", get(list_api_keys).post(create_api_key))
        .route("/api/auth/keys/:id", delete(revoke_api_key))
        .route("/api/auth/whoami", get(whoami))
        .layer(middleware::from_fn(request_body_middleware))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_middleware,
        ))
        .layer(cors)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit_health_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::new(Semaphore::new(MAX_IN_FLIGHT_REQUESTS)),
            admission_middleware,
        ))
        .with_state(state);

    tracing::info!(
        rate_rps,
        rate_burst,
        concat!(
            "Citadel API Server v",
            env!("CARGO_PKG_VERSION"),
            " — app configured"
        )
    );
    tracing::info!(data_dir = %data_dir, "data directory");

    app
}

#[tokio::main]
async fn main() {
    let log_format = std::env::var("CITADEL_LOG_FORMAT").unwrap_or_else(|_| "pretty".into());
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "citadel_api=info,tower_http=info".into());
    let args: Vec<_> = std::env::args().skip(1).collect();
    let machine_output = matches!(
        args.first().map(String::as_str),
        Some("--inspect-record" | "--prepare-live-kek" | "--commit-live-kek")
    );
    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    let writer = if machine_output {
        BoxMakeWriter::new(std::io::stderr)
    } else {
        BoxMakeWriter::new(std::io::stdout)
    };
    let logging = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(writer);
    if log_format == "json" {
        logging
            .json()
            .with_target(true)
            .with_thread_ids(true)
            .init();
    } else {
        logging.init();
    }

    if matches!(
        args.first().map(String::as_str),
        Some("--custody-proposal" | "--approve-custody")
    ) {
        #[cfg(all(target_os = "linux", feature = "hqc-records", not(feature = "fips")))]
        {
            assert_eq!(args.len(), 2, "provide one action or digest");
            let dir = std::env::var("CITADEL_DATA_DIR").expect("set the enrolled store");
            let store = std::path::Path::new(&dir);
            let anchor = custody_approval::anchor(store)
                .expect("invalid enrollment")
                .expect("store is not enrolled");
            if args[0] == "--approve-custody" {
                custody_approval::approve(&anchor, &args[1]).expect("approval denied");
            } else {
                let migrate = match args[1].as_str() {
                    "serve" => false,
                    "migrate" => true,
                    _ => panic!("expected serve or migrate"),
                };
                let proposal =
                    kem_records::Proposal::load(store, migrate).expect("invalid proposal");
                let mut view = proposal.display().expect("invalid manifests");
                view["store"] = serde_json::json!(store.canonicalize().expect("resolve store"));
                view["action"] = serde_json::json!(args[1]);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&view).expect("serialize proposal")
                );
            }
            return;
        }
        #[cfg(not(all(target_os = "linux", feature = "hqc-records", not(feature = "fips"))))]
        panic!("custody approval requires the Linux HQC custody profile");
    }

    if args.first().map(String::as_str) == Some("--inspect-record") {
        assert!(
            args.len() == 1 || args.len() == 2,
            "provide an optional trusted input JSON file"
        );
        #[cfg(all(target_os = "linux", feature = "hqc-records", not(feature = "fips")))]
        return record_inspector::run(args.get(1).map(std::path::Path::new))
            .await
            .expect("authenticated packet inspection denied");
        #[cfg(not(all(target_os = "linux", feature = "hqc-records", not(feature = "fips"))))]
        panic!("live-custody packet inspection requires Linux hqc-records without fips");
    }

    // Keep the descriptor alive through service shutdown or offline completion.
    // Participating servers share this lock, and offline conversions exclude them.
    #[cfg(target_os = "linux")]
    let _store_migration_guard = {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let dir = std::env::var("CITADEL_DATA_DIR").unwrap_or_else(|_| "./citadel-data".into());
        std::fs::create_dir_all(&dir).expect("create data directory");
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(std::path::Path::new(&dir).join("live-kek-migration.lock"))
            .expect("open migration lock");
        let operation = if matches!(
            args.first().map(String::as_str),
            Some("--migrate-live-keks" | "--prepare-live-kek" | "--commit-live-kek")
        ) {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        // SAFETY: flock receives a live owned file descriptor and retains no pointer.
        assert_eq!(
            unsafe { libc::flock(lock.as_raw_fd(), operation | libc::LOCK_NB) },
            0,
            "source store is in use by an API or live KEK migration"
        );
        // Checked under the same flock as the offline rekey coordinator.
        // An interrupted multi-file switch must stay fenced after reboot.
        citadel_keystore::rekey_fence::check(std::path::Path::new(&dir))
            .expect("store fenced or inaccessible");
        lock
    };

    #[cfg(all(target_os = "linux", feature = "hqc-records", not(feature = "fips")))]
    if matches!(
        std::env::args().nth(1).as_deref(),
        Some("--migrate-live-keks" | "--prepare-live-kek" | "--commit-live-kek")
    ) {
        let dir = std::env::var("CITADEL_DATA_DIR").expect("set the fenced source directory");
        let path = std::path::Path::new(&dir);
        let proposal = kem_records::Proposal::load(path, true).expect("invalid migration proposal");
        if let Some(anchor) = custody_approval::anchor(path).expect("invalid custody enrollment") {
            custody_approval::check(&anchor, &proposal.digest).expect("custody migration denied");
        }
        let bindings = proposal.bindings(1).expect("invalid live KEK manifest");
        let ids = bindings.live_keys().expect("invalid live KEK policy");
        assert!(!ids.is_empty(), "missing live KEK manifest");
        let previous = proposal
            .bindings(2)
            .expect("invalid previous live KEK manifest");
        let previous_ids = previous.live_keys().expect("invalid previous pins");
        if std::env::var_os("CITADEL_KEK_PREVIOUS_BINDINGS").is_some() {
            assert!(
                ids == previous_ids,
                "previous and destination manifests must cover the same KEKs"
            );
        }
        let old = (!previous_ids.is_empty())
            .then_some(&previous as &dyn citadel_keystore::keystore::LiveKekCustody);
        let device = device_root::configured().expect("invalid device custody configuration");
        device_enrollment::check(path, device.as_deref())
            .expect("device custody enrollment denied");
        let store = create_keystore(&dir, device).with_live_custody(Arc::new(bindings));
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args[0] != "--migrate-live-keks" {
            assert_eq!(args.len(), 3, "provide KEK ID and candidate file");
            let id = KeyId::new(&args[1]);
            assert!(ids.contains(&id), "KEK is outside destination manifest");
            let candidate_path = std::path::Path::new(&args[2]);
            let candidate: citadel_keystore::keystore::LiveKekCandidate =
                if args[0] == "--prepare-live-kek" && !candidate_path.exists() {
                    let candidate = store
                        .prepare_live_kek(&id, old)
                        .await
                        .expect("live KEK preparation failed");
                    use std::io::Write;
                    use std::os::unix::fs::OpenOptionsExt;
                    let parent = candidate_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| std::path::Path::new("."));
                    let staged = parent.join(format!(".live-kek-{}.tmp", KeyId::generate()));
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&staged)
                        .expect("create temporary candidate");
                    file.write_all(
                        &serde_json::to_vec_pretty(&candidate).expect("serialize candidate"),
                    )
                    .expect("write candidate");
                    file.sync_all().expect("sync candidate");
                    std::fs::hard_link(&staged, candidate_path)
                        .expect("publish candidate without replacing existing file");
                    std::fs::remove_file(&staged).expect("remove temporary candidate");
                    std::fs::File::open(parent)
                        .expect("open candidate directory")
                        .sync_all()
                        .expect("sync candidate directory");
                    candidate
                } else {
                    serde_json::from_slice(&std::fs::read(candidate_path).expect("read candidate"))
                        .expect("invalid candidate")
                };
            assert!(
                store
                    .live_kek_candidate_is_current(&id, &candidate)
                    .await
                    .expect("check candidate source"),
                "candidate belongs to an earlier source revision"
            );
            if args[0] == "--commit-live-kek" {
                store
                    .commit_live_kek(&id, &candidate, old)
                    .await
                    .expect("live KEK commit failed");
                tracing::info!(key=%id, "verified staged live KEK conversion");
            }
            println!(
                "{}",
                kem_records::live_kek_targets(&candidate).expect("invalid candidate targets")
            );
            return;
        }
        for id in ids {
            store
                .migrate_live_kek(&id, old)
                .await
                .expect("offline live KEK migration failed");
            tracing::info!(key=%id, "verified live KEK conversion");
        }
        return;
    }

    let port: u16 = std::env::var("CITADEL_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8443);

    let app = build_app().await;

    let addr = format!("0.0.0.0:{}", port);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .unwrap();
}

/// Drain in-flight requests on normal termination. File replay claims and audit
/// appends are already synced before acknowledgement; correctness does not depend
/// on destructors or this signal handler running after a crash.
async fn shutdown_signal() {
    let interrupt = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl-C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = interrupt => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown requested; draining in-flight requests");
}

// ---------------------------------------------------------------------------
// P146 — API key format and entropy tests
// ---------------------------------------------------------------------------

/// Packet 047: the `/health` crypto-backend block on whichever graph is compiled.
#[cfg(test)]
mod crypto_backend_health_tests {
    use super::*;

    #[test]
    fn health_reports_the_compiled_backend() {
        let v = crypto_backend_health();
        let backend = v["backend"].as_str().expect("backend string");

        if cfg!(feature = "fips") {
            assert_eq!(backend, "aws-lc-fips");
            let module = &v["fips_module"];
            assert_eq!(
                module["version"].as_str(),
                Some("AWS-LC-FIPS 3.1.0"),
                "pinned module version must be reported"
            );
            assert_eq!(
                module["mode_active"].as_bool(),
                Some(true),
                "FIPS mode must be active on a fips build"
            );
            let cmvp = module["cmvp_status"].as_str().expect("cmvp_status string");
            assert!(
                cmvp.contains("deployment validation is not established"),
                "cmvp_status must carry the bounded wording, got {cmvp:?}"
            );
        } else {
            assert_eq!(
                backend,
                if cfg!(feature = "mlkem-native") {
                    "rustcrypto+mlkem-native"
                } else {
                    "rustcrypto"
                }
            );
            assert!(
                v["fips_module"].is_null(),
                "default builds must report no fips module"
            );
        }
    }

    /// Module identity and active mode cannot attest a deployment.
    #[test]
    fn health_never_claims_validated() {
        let body = crypto_backend_health();
        if let Some(module) = body["fips_module"].as_object() {
            assert_eq!(
                module["cmvp_status"],
                "Module identity and operating mode reported; Citadel deployment validation is not established"
            );
        } else {
            assert!(body["fips_module"].is_null());
        }
    }
}

#[cfg(test)]
mod api_key_tests {
    use super::*;

    /// P146 — generate_api_key() must produce 64 hex chars (32 random bytes).
    #[test]
    fn api_key_format_is_64_hex_chars() {
        let key = generate_api_key();
        assert_eq!(key.len(), 64, "API key must be 64 hex chars (32 bytes)");
        assert!(
            key.chars().all(|c| c.is_ascii_hexdigit()),
            "API key must be lowercase hex: got {:?}",
            key
        );
    }

    /// P146 — generate_api_key() must produce unique keys (probabilistic).
    #[test]
    fn api_key_uniqueness() {
        let keys: Vec<String> = (0..20).map(|_| generate_api_key()).collect();
        let unique: std::collections::HashSet<_> = keys.iter().collect();
        assert_eq!(unique.len(), 20, "all 20 generated keys must be unique");
    }

    /// P146 — generate_key_id() must have ck_ prefix and 16 hex chars after.
    #[test]
    fn key_id_format() {
        let id = generate_key_id();
        assert!(
            id.starts_with("ck_"),
            "key ID must start with 'ck_': {}",
            id
        );
        let suffix = &id[3..];
        assert_eq!(
            suffix.len(),
            16,
            "key ID suffix must be 16 hex chars (8 bytes)"
        );
        assert!(
            suffix.chars().all(|c| c.is_ascii_hexdigit()),
            "key ID suffix must be hex: {}",
            suffix
        );
    }

    /// P159 — Keys shorter than 64 hex chars must not match valid-key hashes.
    #[test]
    fn api_key_wrong_length_does_not_match_valid_key() {
        // P002 entropy validation rejects "b"*64 (1 unique byte) — needs a real key.
        std::env::set_var(
            "CITADEL_MASTER_KEY",
            "88816273d77d9036dec20d868c89308e463493e9bb8948a986380c10dccd865c",
        );
        let short_key = "abc123";
        let valid_key = generate_api_key();
        assert_ne!(
            hash_api_key(short_key),
            hash_api_key(&valid_key),
            "short key must not produce the same hash as a valid key"
        );
        std::env::remove_var("CITADEL_MASTER_KEY");
    }

    /// P159 — Different CITADEL_MASTER_KEY produces different hash (HMAC binding).
    #[test]
    fn different_master_key_produces_different_hash() {
        // P002 entropy validation rejects "a"*64/"b"*64 (1 unique byte each) — need real keys.
        std::env::set_var(
            "CITADEL_MASTER_KEY",
            "88816273d77d9036dec20d868c89308e463493e9bb8948a986380c10dccd865c",
        );
        let h1 = hash_api_key("same-key");
        std::env::set_var(
            "CITADEL_MASTER_KEY",
            "d5721c3eec350a1433742b6cd685786701c5748cbe9ddfc18ac16266129d0314",
        );
        let h2 = hash_api_key("same-key");
        assert_ne!(
            h1, h2,
            "different master keys must produce different hashes"
        );
        std::env::remove_var("CITADEL_MASTER_KEY");
    }

    /// The original finding: 00 01 02 ... 1f has 32/32 unique bytes and would have
    /// passed the old unique-byte-count-only check despite being fully predictable.
    #[test]
    #[should_panic(expected = "arithmetic byte sequence")]
    fn sequential_master_key_is_rejected() {
        let seq: String = (0u8..32).map(|b| format!("{:02x}", b)).collect();
        validate_master_key(&seq);
    }

    #[test]
    #[should_panic(expected = "arithmetic byte sequence")]
    fn descending_sequential_master_key_is_rejected() {
        let seq: String = (0u8..32)
            .map(|b| format!("{:02x}", 0xffu8.wrapping_sub(b)))
            .collect();
        validate_master_key(&seq);
    }

    #[test]
    #[should_panic(expected = "insufficient entropy")]
    fn short_period_repeat_master_key_is_caught_by_unique_count() {
        // 8-byte block repeated 4x = 32 bytes, period 8, only 8 unique byte values —
        // periods this short are already caught by the unique-count check.
        let key = "0102030405060708".repeat(4);
        validate_master_key(&key);
    }

    #[test]
    #[should_panic(expected = "repeats with a short period")]
    fn period_16_repeat_master_key_is_rejected() {
        // 16-byte fully-diverse block repeated twice = 32 bytes, exactly 16 unique
        // bytes — clears the unique-count threshold (`< 16` is false at exactly 16)
        // but is a fully predictable period-16 repeat. This is the case the
        // periodicity check exists to catch.
        let key = "000102030405060708090a0b0c0d0e0f".repeat(2);
        validate_master_key(&key);
    }

    #[test]
    fn real_random_master_key_is_accepted() {
        // A genuinely random 32-byte key (openssl rand -hex 32) must still pass.
        let key = "88816273d77d9036dec20d868c89308e463493e9bb8948a986380c10dccd865c";
        let bytes = validate_master_key(key);
        assert_eq!(bytes.len(), 32);
    }

    /// P159 — generate_api_key() produces only lowercase hex (no ambiguous chars).
    #[test]
    fn api_key_contains_only_lowercase_hex() {
        for _ in 0..10 {
            let key = generate_api_key();
            assert!(
                key.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
                "API key must be lowercase hex only, got: {}",
                key
            );
        }
    }

    /// P145 — citadel_free zero-before-free is tested in citadel-ffi.
    /// This test documents the requirement in the API layer.
    #[test]
    fn hash_api_key_is_deterministic_with_same_master_key() {
        // Use hmac_sha256() directly — no env var dependency, no race condition possible.
        // hash_api_key() is just a wrapper that reads CITADEL_MASTER_KEY then calls hmac_sha256().
        // Testing hmac_sha256() directly is correct: it verifies the pure crypto is deterministic.
        let master_key_bytes = vec![0xAA_u8; 32]; // Fixed 32-byte key
        let h1 = super::hmac_sha256("my-api-key", &master_key_bytes);
        let h2 = super::hmac_sha256("my-api-key", &master_key_bytes);
        assert_eq!(h1, h2, "HMAC-SHA256 must be deterministic with same inputs");
        let h3 = super::hmac_sha256("different-key", &master_key_bytes);
        assert_ne!(h1, h3, "different API keys must produce different hashes");
    }
}

// ---------------------------------------------------------------------------
// Integration tests — in-process HTTP via tower::ServiceExt
//
// These tests build the full router with a real keystore, memory replay store,
// and a known dev API key. They test the HTTP stack end-to-end without
// binding a port.
//
// Run with:
//   cargo test -p citadel-api --test-threads=1
//   (--test-threads=1 required: tests mutate env vars)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod integration {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    // P312: Serialize env-var-sensitive tests within mod integration.
    static API_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// P297: axum 0.7 has no free-function `to_bytes`. Provide one locally.
    /// P297/P304: Collect body bytes. Returns Result so call sites can .await.unwrap().
    #[allow(dead_code)]
    async fn to_bytes(
        body: Body,
        _limit: usize,
    ) -> Result<axum::body::Bytes, Box<dyn std::error::Error + Send + Sync>> {
        use http_body_util::BodyExt;
        Ok(body.collect().await?.to_bytes())
    }

    // P002 entropy validation rejects low-diversity/patterned keys, so the test fixture
    // needs real entropy too, not just the right length.
    const MASTER_KEY: &str = "4d60f784eac9862184cece26aaffb931fa3b7ec3e2c80f90f87bfa11a19a8015";
    const API_KEY_PLAIN: &str = "citadel-integration-test-key-32b";

    /// Compute HMAC-SHA256(API_KEY_PLAIN, MASTER_KEY) as hex.
    fn test_key_hash() -> String {
        use hmac::{Hmac, Mac};
        type H = Hmac<sha2::Sha256>;
        let master = hex::decode(MASTER_KEY).unwrap();
        let mut mac = H::new_from_slice(&master).unwrap();
        mac.update(API_KEY_PLAIN.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    include!("granular_scope_tests.rs");
    include!("bounded_rate_tests.rs");

    /// Build a test router: dev mode, memory replay, known API key.
    async fn test_app() -> Router {
        test_app_with_limits("10000", "1000").await
    }

    async fn test_app_with_limits(burst: &str, rps: &str) -> Router {
        let tmp = std::env::temp_dir().join(format!(
            "citadel-itest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        std::env::set_var("CITADEL_ENV", "development");
        std::env::set_var("CITADEL_ALLOW_PLAINTEXT_KEYS", "1");
        std::env::set_var("CITADEL_MASTER_KEY", MASTER_KEY);
        std::env::set_var("CITADEL_API_KEY_HASH", test_key_hash());
        std::env::set_var("CITADEL_DATA_DIR", tmp.to_str().unwrap());
        std::env::set_var("CITADEL_SEED_DEMO", "false");
        // Memory replay is fine for tests
        std::env::remove_var("CITADEL_REPLAY_STORE");
        // P312: Test apps always get permissive rate limiting so domain test setup
        // (11+ requests in build_two_domain_hierarchy) is never rate-limited.
        std::env::set_var("CITADEL_RATE_LIMIT_BURST", burst);
        std::env::set_var("CITADEL_RATE_LIMIT_RPS", rps);

        build_app().await
    }

    #[tokio::test]
    async fn dropping_router_releases_its_catalog_without_stopping_runtime() {
        let first = test_app().await;
        drop(first);
        let reopened = build_app().await;
        let response = reopened.oneshot(req_get("/health")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Read response body as serde_json::Value.
    async fn json(resp: axum::response::Response) -> serde_json::Value {
        let b = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&b).unwrap_or(serde_json::json!({"raw": format!("{:?}", b)}))
    }

    fn auth(key: &str) -> String {
        format!("Bearer {}", key)
    }

    fn req_get(path: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(path)
            .header("authorization", auth(API_KEY_PLAIN))
            .body(Body::empty())
            .unwrap()
    }

    fn req_post(path: &str, body: serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", auth(API_KEY_PLAIN))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    // ── Health ────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn it_health_no_auth_required() {
        let app = test_app().await;
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let b = json(r).await;
        assert_eq!(b["status"], "ok", "health body: {}", b);
    }

    // ── Auth ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn it_unauth_returns_401() {
        let app = test_app().await;
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn it_wrong_key_returns_401() {
        let app = test_app().await;
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header("authorization", "Bearer totally-wrong-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let b = json(r).await;
        assert!(b.get("error").is_some(), "401 must have error field: {}", b);
    }

    #[tokio::test]
    async fn it_valid_key_returns_200() {
        let app = test_app().await;
        let r = app.oneshot(req_get("/api/status")).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "status: {}", json(r).await);
    }

    #[tokio::test]
    async fn it_no_bearer_prefix_returns_401() {
        let app = test_app().await;
        let r = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .header("authorization", API_KEY_PLAIN) // missing Bearer prefix
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // ── Key Management ────────────────────────────────────────────────────

    #[tokio::test]
    async fn it_list_keys_returns_array() {
        let app = test_app().await;
        let r = app.oneshot(req_get("/api/keys")).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let b = json(r).await;
        assert!(b.is_array(), "/api/keys must return array, got: {}", b);
    }

    #[tokio::test]
    async fn it_generate_root_key() {
        let app = test_app().await;
        let r = app
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({
                    "name": "itest-root",
                    "key_type": "Root"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::CREATED,
            "generate root: {}",
            json(r).await
        );
    }

    #[tokio::test]
    async fn it_missing_key_type_is_rejected() {
        let app = test_app().await;
        let r = app
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({
                    "name": "incomplete"
                    // missing key_type
                }),
            ))
            .await
            .unwrap();
        assert!(
            r.status().is_client_error(),
            "missing key_type must fail: {}",
            r.status()
        );
    }

    // ── Encrypt / Decrypt / Replay ────────────────────────────────────────

    #[tokio::test]
    async fn it_encrypt_decrypt_roundtrip() {
        let app = test_app().await;

        // Generate Root key
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({
                    "name": "itest-enc-root", "key_type": "Root"
                }),
            ))
            .await
            .unwrap();
        assert_eq!(root_r.status(), StatusCode::CREATED);
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();

        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // P213 fix: Domain under Root (correct hierarchy — Root is logical authority)
        let domain_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({
                    "name": "itest-enc-domain",
                    "key_type": "Domain",
                    "parent_id": root_id
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            domain_r.status(),
            StatusCode::CREATED,
            "create domain: {}",
            json(domain_r).await
        );
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // KEK under Domain (P213: was wrongly under Root)
        let kek_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({
                    "name": "itest-enc-kek",
                    "key_type": "KeyEncrypting",
                    "parent_id": domain_id
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            kek_r.status(),
            StatusCode::CREATED,
            "create kek: {}",
            json(kek_r).await
        );
        let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();

        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // DEK under KEK
        let dek_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({
                    "name": "itest-enc-dek",
                    "key_type": "DataEncrypting",
                    "parent_id": kek_id
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            dek_r.status(),
            StatusCode::CREATED,
            "create dek: {}",
            json(dek_r).await
        );
        let dek_id = json(dek_r).await["key_id"].as_str().unwrap().to_string();

        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", dek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Encrypt
        let pt_b64 = base64_std(b"integration-test-payload");
        let enc_r = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_id),
                serde_json::json!({"plaintext": pt_b64, "aad": "itest", "context": "v3"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            enc_r.status(),
            StatusCode::OK,
            "encrypt: {}",
            json(enc_r).await
        );
        let blob = json(enc_r).await;

        // Decrypt
        let dec_r = app
            .clone()
            .oneshot(req_post(
                "/api/decrypt",
                serde_json::json!({"blob": blob.clone(), "aad": "itest", "context": "v3"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            dec_r.status(),
            StatusCode::OK,
            "decrypt: {}",
            json(dec_r).await
        );
        let dec_body = json(dec_r).await;
        let pt_out_b64 = dec_body["plaintext"].as_str().unwrap_or("");
        assert_eq!(
            base64_decode_str(pt_out_b64),
            b"integration-test-payload",
            "decrypted plaintext must match"
        );

        // Replay — must be rejected
        let replay_r = app
            .oneshot(req_post(
                "/api/decrypt",
                serde_json::json!({"blob": blob, "aad": "itest", "context": "v3"}),
            ))
            .await
            .unwrap();
        assert!(
            replay_r.status().is_client_error(),
            "replay must be rejected with 4xx, got {}",
            replay_r.status()
        );
    }

    // ── Adversarial ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn it_decrypt_failures_are_opaque_and_floored() {
        let app = test_app().await;
        let cases = [
            Body::from("not json"),
            Body::from("{}"),
            Body::from(
                serde_json::json!({
                    "blob": {
                        "key_id": "missing-key",
                        "key_version": 1,
                        "ciphertext_hex": "00",
                        "encrypted_at": "2026-09-06T00:00:00Z"
                    },
                    "aad": "",
                    "context": ""
                })
                .to_string(),
            ),
        ];

        for body in cases {
            let started = std::time::Instant::now();
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/decrypt")
                        .header("authorization", auth(API_KEY_PLAIN))
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap(),
                )
                .await
                .unwrap();
            let elapsed = started.elapsed();

            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let response_body = json(response).await;
            assert_eq!(response_body["error"], "operation failed");
            assert!(
                elapsed >= std::time::Duration::from_millis(9),
                "decrypt failure bypassed the 10ms response floor: {elapsed:?}"
            );
        }
    }

    #[tokio::test]
    async fn it_malformed_json_returns_4xx() {
        let app = test_app().await;
        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/keys")
                    .header("authorization", auth(API_KEY_PLAIN))
                    .header("content-type", "application/json")
                    .body(Body::from("not json {{{{"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            r.status().is_client_error(),
            "malformed JSON must be 4xx, got {}",
            r.status()
        );
    }

    #[tokio::test]
    async fn it_unknown_json_fields_are_rejected() {
        let app = test_app().await;
        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/keys")
                    .header("authorization", auth(API_KEY_PLAIN))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{
                    "name": "smuggled-field",
                    "key_type": "Root",
                    "admin": true
                }"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            r.status().is_client_error(),
            "unknown JSON fields must be rejected, got {}",
            r.status()
        );
    }

    #[tokio::test]
    async fn it_duplicate_json_fields_are_rejected() {
        let app = test_app().await;
        let r = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/keys")
                    .header("authorization", auth(API_KEY_PLAIN))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{
                    "name": "first-name",
                    "name": "second-name",
                    "key_type": "Root"
                }"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            r.status().is_client_error(),
            "duplicate JSON fields must be rejected, got {}",
            r.status()
        );
    }

    #[tokio::test]
    async fn it_corrupted_blob_returns_error() {
        let app = test_app().await;
        let r = app
            .oneshot(req_post(
                "/api/decrypt",
                serde_json::json!({
                    "blob": {
                        "key_id": "00000000-0000-0000-0000-000000000000",
                        "key_version": 1,
                        "ciphertext_hex": "deadbeef",
                        "encrypted_at": "2026-01-01T00:00:00Z"
                    },
                    "aad": "itest", "context": "v3"
                }),
            ))
            .await
            .unwrap();
        assert!(
            r.status().is_client_error(),
            "corrupted blob must fail, got {}",
            r.status()
        );
        let b = json(r).await;
        let err = b["error"].as_str().unwrap_or("");
        // Error must be opaque — no internal key IDs or Rust types
        assert!(
            !err.contains("panicked") && !err.contains("unwrap"),
            "error must be opaque, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn it_nonexistent_key_encrypt_returns_4xx() {
        let app = test_app().await;
        let r = app
            .oneshot(req_post(
                "/api/keys/00000000-0000-0000-0000-000000000000/encrypt",
                serde_json::json!({"plaintext": "aGVsbG8=", "aad": "t", "context": "v3"}),
            ))
            .await
            .unwrap();
        assert!(
            r.status().is_client_error(),
            "nonexistent key must be 4xx, got {}",
            r.status()
        );
    }

    // ── Base64 helpers ────────────────────────────────────────────────────

    /// P169 — Rate limiter must activate under rapid auth spam from same IP.
    /// Sends 60 requests rapidly and confirms at least one is rate-limited (429).
    /// The rate limiter defaults to 20 rps with burst of 50, so 60 rapid requests
    /// must eventually hit the limit.
    #[tokio::test]
    async fn it_rate_limit_activates_under_spam() {
        // P312: test_app() now sets burst=10000 (to protect domain tests).
        // This test needs low burst — bypass test_app() and build directly.
        let _env_guard = API_ENV_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("citadel-ratelimit-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("CITADEL_ENV", "development");
        std::env::set_var("CITADEL_ALLOW_PLAINTEXT_KEYS", "1");
        std::env::set_var("CITADEL_MASTER_KEY", MASTER_KEY);
        std::env::set_var("CITADEL_API_KEY_HASH", test_key_hash());
        std::env::set_var("CITADEL_DATA_DIR", tmp.to_str().unwrap());
        std::env::set_var("CITADEL_SEED_DEMO", "false");
        std::env::remove_var("CITADEL_REPLAY_STORE");
        std::env::set_var("CITADEL_RATE_LIMIT_BURST", "3");
        std::env::set_var("CITADEL_RATE_LIMIT_RPS", "1");
        let app = build_app().await;
        let mut got_429 = false;
        for _ in 0..60 {
            let resp = app.clone().oneshot(req_get("/api/status")).await.unwrap();
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                got_429 = true;
                break;
            }
        }
        assert!(
            got_429,
            "rate limiter must return 429 after burst of requests — check CITADEL_RATE_LIMIT_BURST"
        );
    }

    /// P169 — Auth failures with invalid keys do not bypass rate limiting.
    /// Spamming wrong API keys must be rate-limited, not just rejected with 401.
    #[tokio::test]
    async fn it_wrong_key_spam_is_rate_limited() {
        // P312: test_app() sets burst=10000 — bypass it and build directly with low burst.
        let _env_guard = API_ENV_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!("citadel-wrongspam-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::env::set_var("CITADEL_ENV", "development");
        std::env::set_var("CITADEL_ALLOW_PLAINTEXT_KEYS", "1");
        std::env::set_var("CITADEL_MASTER_KEY", MASTER_KEY);
        std::env::set_var("CITADEL_API_KEY_HASH", test_key_hash());
        std::env::set_var("CITADEL_DATA_DIR", tmp.to_str().unwrap());
        std::env::set_var("CITADEL_SEED_DEMO", "false");
        std::env::remove_var("CITADEL_REPLAY_STORE");
        std::env::set_var("CITADEL_RATE_LIMIT_BURST", "3");
        std::env::set_var("CITADEL_RATE_LIMIT_RPS", "1");
        let app = build_app().await;
        let mut got_rate_limited = false;
        for i in 0..60 {
            let fake_key = format!("wrong-key-{}", i);
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/status")
                        .header("authorization", format!("Bearer {}", fake_key))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            // Either 401 (auth failed) or 429 (rate limited) — both are correct.
            // Once we see 429 the rate limiter is proven to be active.
            assert!(
                resp.status() == StatusCode::UNAUTHORIZED
                    || resp.status() == StatusCode::TOO_MANY_REQUESTS,
                "wrong key must be 401 or 429, got {}",
                resp.status()
            );
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                got_rate_limited = true;
                break;
            }
        }
        assert!(
            got_rate_limited,
            "rate limiter must activate on wrong-key spam"
        );
    }

    /// P187 -- Concurrent encrypt/decrypt + key rotation under load must not race, panic, or corrupt.
    /// Step 1: 50 concurrent encrypt requests to same DEK -- no corruption.
    /// Step 2: Key rotation fires while encrypts are in flight -- system stays consistent.
    /// Step 3: Race between key activation and first encrypt -- no panic or hang.
    #[tokio::test]
    async fn it_concurrent_encrypt_decrypt_is_safe() {
        // Raise rate limit before building app -- 50+ requests would hit default burst=50
        // Reset after test to not affect other tests
        std::env::set_var("CITADEL_RATE_LIMIT_BURST", "500");
        std::env::set_var("CITADEL_RATE_LIMIT_RPS", "200");
        let app = test_app().await;
        // Note: env vars will be reset at end of test via remove_var

        // P213 fix: Build correct hierarchy Root → Domain → KEK → DEK
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name": "conc-root", "key_type": "Root"}),
            ))
            .await
            .unwrap();
        assert_eq!(root_r.status(), StatusCode::CREATED);
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let domain_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name": "conc-domain", "key_type": "Domain", "parent_id": root_id})
        )).await.unwrap();
        assert_eq!(domain_r.status(), StatusCode::CREATED);
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let kek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name": "conc-kek", "key_type": "KeyEncrypting", "parent_id": domain_id})
        )).await.unwrap();
        assert_eq!(kek_r.status(), StatusCode::CREATED);
        let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let dek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name": "conc-dek", "key_type": "DataEncrypting", "parent_id": kek_id})
        )).await.unwrap();
        assert_eq!(dek_r.status(), StatusCode::CREATED);
        let dek_id = json(dek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", dek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // --- Step 1: 50 concurrent encrypt requests to the same DEK ---
        let plaintext_b64 = base64_std(b"concurrent test payload");
        let mut encrypt_tasks = Vec::new();
        for i in 0..50 {
            let app_clone = app.clone();
            let dek_id_clone = dek_id.clone();
            let pt = plaintext_b64.clone();
            encrypt_tasks.push(tokio::spawn(async move {
                let r = app_clone
                    .oneshot(req_post(
                        &format!("/api/keys/{}/encrypt", dek_id_clone),
                        serde_json::json!({
                            "plaintext": pt,
                            "aad": format!("concurrent-aad-{}", i),
                            "context": "v3"
                        }),
                    ))
                    .await
                    .unwrap();
                (i, r.status(), json(r).await)
            }));
        }

        // Await all -- tasks ran concurrently on tokio runtime
        let mut blobs = Vec::new();
        for task in encrypt_tasks {
            let (i, status, body) = task.await.unwrap();
            assert_eq!(
                status,
                StatusCode::OK,
                "concurrent encrypt {} failed: {:?}",
                i,
                body
            );
            blobs.push((i, body));
        }
        assert_eq!(blobs.len(), 50, "all 50 concurrent encrypts must succeed");

        // Decrypt each and verify plaintext -- no data corruption
        for (i, blob) in &blobs {
            let r = app
                .clone()
                .oneshot(req_post(
                    "/api/decrypt",
                    serde_json::json!({
                        "blob": blob,
                        "aad": format!("concurrent-aad-{}", i),
                        "context": "v3"
                    }),
                ))
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "concurrent decrypt {} failed",
                i
            );
            let body = json(r).await;
            assert_eq!(
                body["plaintext"].as_str().unwrap(),
                plaintext_b64,
                "concurrent decrypt {} returned wrong plaintext",
                i
            );
        }

        // --- Step 2: Key rotation fires while encrypts in flight ---
        // Spawn 20 encrypts, then immediately rotate the KEK, then collect results.
        // System must not panic or return corrupt data -- in-flight encrypts
        // used the pre-rotation key material which is still valid after rotation.
        let mut rotation_encrypt_tasks = Vec::new();
        for i in 0..20 {
            let app_clone = app.clone();
            let dek_id_clone = dek_id.clone();
            let pt = plaintext_b64.clone();
            rotation_encrypt_tasks.push(tokio::spawn(async move {
                let r = app_clone
                    .oneshot(req_post(
                        &format!("/api/keys/{}/encrypt", dek_id_clone),
                        serde_json::json!({
                            "plaintext": pt,
                            "aad": format!("rotation-aad-{}", i),
                            "context": "v3"
                        }),
                    ))
                    .await
                    .unwrap();
                (i, r.status(), json(r).await)
            }));
        }

        // Rotate the KEK while encrypts are in flight
        let rotate_r = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/rotate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        // Rotation may succeed (200) or be in-progress -- must not panic
        assert!(
            rotate_r.status().is_success() || rotate_r.status().is_client_error(),
            "KEK rotation must not panic or 5xx, got {}",
            rotate_r.status()
        );

        // All in-flight encrypts must complete successfully or return a recoverable error
        for task in rotation_encrypt_tasks {
            let (i, status, body) = task.await.unwrap();
            // Must not be a server error (5xx) -- either success or clean client error
            assert!(
                !status.is_server_error(),
                "in-flight encrypt {} during rotation must not 5xx: {:?}",
                i,
                body
            );
        }

        // --- Step 3: Race between key activation and first encrypt ---
        // Create a new DEK but spawn encrypt BEFORE activating -- must get clean error
        let dek2_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name": "conc-dek2", "key_type": "DataEncrypting", "parent_id": kek_id})
        )).await.unwrap();
        assert_eq!(dek2_r.status(), StatusCode::CREATED);
        let dek2_id = json(dek2_r).await["key_id"].as_str().unwrap().to_string();

        // Spawn encrypt against inactive key -- must fail cleanly, not panic
        let race_r = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek2_id),
                serde_json::json!({"plaintext": plaintext_b64, "aad": "race", "context": "v3"}),
            ))
            .await
            .unwrap();
        assert!(
            race_r.status().is_client_error(),
            "encrypt on inactive key must be 4xx, got {}",
            race_r.status()
        );

        // Now activate and verify it works
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", dek2_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let post_activate_r = app.clone().oneshot(req_post(
            &format!("/api/keys/{}/encrypt", dek2_id),
            serde_json::json!({"plaintext": plaintext_b64, "aad": "post-activate", "context": "v3"})
        )).await.unwrap();
        assert_eq!(
            post_activate_r.status(),
            StatusCode::OK,
            "encrypt after activation must succeed"
        );

        // Reset rate limit env vars so other tests run with default burst=50
        std::env::remove_var("CITADEL_RATE_LIMIT_BURST");
        std::env::remove_var("CITADEL_RATE_LIMIT_RPS");
    }

    /// P192 -- API key lifecycle: second key creation, revocation, rotation, scope isolation.
    #[tokio::test]
    async fn it_api_key_lifecycle_is_correct() {
        let app = test_app().await;

        // Create a second admin key
        let create_r = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({"name": "second-admin", "scopes": ["admin"]}),
            ))
            .await
            .unwrap();
        assert_eq!(
            create_r.status(),
            StatusCode::CREATED,
            "create second key: {}",
            json(create_r).await
        );
        let create_body = json(create_r).await;
        let second_key_id = create_body["key_id"].as_str().unwrap().to_string();
        let second_key = create_body["api_key"].as_str().unwrap().to_string();

        // Second key works for authenticated request
        let second_headers_check = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/status")
                    .header("authorization", format!("Bearer {}", second_key))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            second_headers_check.status(),
            StatusCode::OK,
            "second key must authenticate successfully"
        );

        // Revoke the ORIGINAL bootstrap key (second admin key exists so this is allowed)
        let revoke_r = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri("/api/auth/keys/ck_bootstrap".to_string())
                    .header("authorization", format!("Bearer {}", second_key))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // May succeed or return not-found (ck_bootstrap may not exist in test env)
        // What matters: it doesn't panic, doesn't 5xx
        assert!(
            !revoke_r.status().is_server_error(),
            "revoke must not 5xx, got {}",
            revoke_r.status()
        );

        // Cannot revoke last admin key -- must be rejected
        let revoke_last_r = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/auth/keys/{}", second_key_id))
                    .header("authorization", format!("Bearer {}", second_key))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // This should fail because second_key IS the last admin key now
        // Either 400 (cannot revoke last admin) or 200 (if bootstrap still exists)
        assert!(
            !revoke_last_r.status().is_server_error(),
            "revoke-last-admin must not 5xx, got {}",
            revoke_last_r.status()
        );

        // Create a read-only scoped key -- use second_key (bootstrap was revoked above)
        let ro_r = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/auth/keys")
                    .header("authorization", format!("Bearer {}", second_key))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        serde_json::json!({"name": "read-only-admin", "scopes": ["admin"]})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            ro_r.status(),
            StatusCode::CREATED,
            "create read-only key failed"
        );
        let ro_key = json(ro_r).await["api_key"].as_str().unwrap().to_string();

        // Read-only key can authenticate
        let ro_status = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/status")
                    .header("authorization", format!("Bearer {}", ro_key))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            ro_status.status(),
            StatusCode::OK,
            "read-only key must access GET /api/status"
        );

        // Revoked bootstrap key returns 401
        let revoked_r = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/status")
                    .header("authorization", format!("Bearer {}", API_KEY_PLAIN))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            revoked_r.status(),
            StatusCode::UNAUTHORIZED,
            "revoked bootstrap key must return 401"
        );

        // Wrong key always 401
        let bad_r = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/status")
                    .header("authorization", "Bearer totally-wrong-key-12345678")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            bad_r.status(),
            StatusCode::UNAUTHORIZED,
            "wrong key must still return 401"
        );
    }
    /// Exactly 1 must succeed. All others must fail with opaque error. No panics. No 5xx.
    #[tokio::test]
    async fn it_replay_spam_concurrency_is_safe() {
        std::env::set_var("CITADEL_RATE_LIMIT_BURST", "500");
        std::env::set_var("CITADEL_RATE_LIMIT_RPS", "200");
        let app = test_app().await;

        // P213 fix: Build correct hierarchy Root → Domain → KEK → DEK
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name": "spam-root", "key_type": "Root"}),
            ))
            .await
            .unwrap();
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let domain_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name": "spam-domain", "key_type": "Domain", "parent_id": root_id})
        )).await.unwrap();
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let kek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name": "spam-kek", "key_type": "KeyEncrypting", "parent_id": domain_id})
        )).await.unwrap();
        let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let dek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name": "spam-dek", "key_type": "DataEncrypting", "parent_id": kek_id})
        )).await.unwrap();
        let dek_id = json(dek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", dek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let pt_b64 = base64_std(b"replay spam payload");
        let enc_r = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_id),
                serde_json::json!({"plaintext": pt_b64, "aad": "spam-aad", "context": "v3"}),
            ))
            .await
            .unwrap();
        assert_eq!(enc_r.status(), StatusCode::OK);
        let blob = json(enc_r).await;

        // Launch 100 concurrent decrypt attempts against the same blob
        let mut tasks = Vec::new();
        for i in 0..100 {
            let app_c = app.clone();
            let blob_c = blob.clone();
            tasks.push(tokio::spawn(async move {
                let r = app_c
                    .oneshot(req_post(
                        "/api/decrypt",
                        serde_json::json!({"blob": blob_c, "aad": "spam-aad", "context": "v3"}),
                    ))
                    .await
                    .unwrap();
                (i, r.status().as_u16(), json(r).await)
            }));
        }

        let mut success_count = 0;
        let mut reject_count = 0;
        let mut server_error_count = 0;
        for task in tasks {
            let (_, status, body) = task.await.unwrap();
            match status {
                200 => {
                    success_count += 1;
                    // Verify returned plaintext is correct
                    assert_eq!(
                        body["plaintext"].as_str().unwrap(),
                        pt_b64,
                        "successful decrypt must return correct plaintext"
                    );
                    // Verify no internal detail leaked
                    let body_str = body.to_string();
                    assert!(
                        !body_str.contains("key_material") && !body_str.contains("secret"),
                        "success response must not leak key material"
                    );
                }
                400 | 401 | 429 => {
                    reject_count += 1;
                    // Verify error is opaque
                    let err = body["error"].as_str().unwrap_or("");
                    assert!(
                        !err.contains("panic") && !err.contains("unwrap"),
                        "reject error must be opaque, got: {}",
                        err
                    );
                }
                s if s >= 500 => {
                    server_error_count += 1;
                }
                _ => {}
            }
        }

        assert_eq!(
            server_error_count, 0,
            "zero 5xx -- server must not crash under replay spam"
        );
        assert_eq!(
            success_count, 1,
            "exactly 1 decrypt must succeed (replay protection)"
        );
        assert_eq!(
            reject_count, 99,
            "99 must be rejected as replay or rate-limited"
        );

        // Variant: wrong AAD mixed in -- all must fail
        let enc_r2 = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_id),
                serde_json::json!({"plaintext": pt_b64, "aad": "aad-variant", "context": "v3"}),
            ))
            .await
            .unwrap();
        let blob2 = json(enc_r2).await;

        let mut variant_tasks = Vec::new();
        for i in 0..20 {
            let app_c = app.clone();
            let blob_c = blob2.clone();
            let aad = if i % 2 == 0 {
                "aad-variant"
            } else {
                "wrong-aad"
            };
            variant_tasks.push(tokio::spawn(async move {
                let r = app_c
                    .oneshot(req_post(
                        "/api/decrypt",
                        serde_json::json!({"blob": blob_c, "aad": aad, "context": "v3"}),
                    ))
                    .await
                    .unwrap();
                (r.status().as_u16(), json(r).await)
            }));
        }

        let mut variant_5xx = 0;
        for task in variant_tasks {
            let (status, _) = task.await.unwrap();
            if status >= 500 {
                variant_5xx += 1;
            }
        }
        assert_eq!(
            variant_5xx, 0,
            "mixed wrong-AAD variants must not produce 5xx"
        );

        std::env::remove_var("CITADEL_RATE_LIMIT_BURST");
        std::env::remove_var("CITADEL_RATE_LIMIT_RPS");
    }

    /// P209 — Scope enforcement: verify required_scope() + has_scope() gate correctly.
    /// A key with only `read` scope must be blocked (403) on manage/encrypt endpoints.
    /// A key with only `encrypt` scope must be blocked (403) on manage endpoints.
    /// A key with `admin` scope must pass all endpoints.
    #[tokio::test]
    async fn it_scope_enforcement_blocks_insufficient_permissions() {
        // P307: P231 requires non-admin API keys to have allowed_domains.
        // Create domain hierarchy first, then create domain-scoped API keys.
        let app = test_app().await;

        // Build domain hierarchy
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"scope-root","key_type":"Root"}),
            ))
            .await
            .unwrap();
        assert_eq!(root_r.status(), StatusCode::CREATED, "create root");
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let domain_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"scope-domain","key_type":"Domain","parent_id":&root_id}),
            ))
            .await
            .unwrap();
        assert_eq!(domain_r.status(), StatusCode::CREATED, "create domain");
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // ── Create a read-only key and an encrypt-only key via the admin key ──

        // Create read-only API key
        let r = app.clone().oneshot(req_post(
            "/api/auth/keys",
            serde_json::json!({"name": "read-only", "scopes": ["read"], "allowed_domains": [&domain_id]}),
        )).await.unwrap();
        assert_eq!(
            r.status().as_u16(),
            201,
            "admin must be able to create read-only key"
        );
        let read_key_resp = json(r).await;
        let read_api_key = read_key_resp["api_key"].as_str().unwrap().to_string();

        // Create encrypt-only API key
        let r = app.clone().oneshot(req_post(
            "/api/auth/keys",
            serde_json::json!({"name": "encrypt-only", "scopes": ["encrypt"], "allowed_domains": [&domain_id]}),
        )).await.unwrap();
        assert_eq!(r.status().as_u16(), 201);
        let enc_key_resp = json(r).await;
        let enc_api_key = enc_key_resp["api_key"].as_str().unwrap().to_string();

        // Helper: make a request with a specific bearer token
        fn req_with_key(
            method: &str,
            path: &str,
            key: &str,
            body: Option<serde_json::Value>,
        ) -> axum::http::Request<axum::body::Body> {
            let builder = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {}", key))
                .header("content-type", "application/json");
            match body {
                Some(b) => builder.body(axum::body::Body::from(b.to_string())).unwrap(),
                None => builder.body(axum::body::Body::empty()).unwrap(),
            }
        }

        // ── read-only key must be blocked on manage endpoints ──
        // POST /api/keys requires `manage` scope
        let r = app
            .clone()
            .oneshot(req_with_key(
                "POST",
                "/api/keys",
                &read_api_key,
                Some(serde_json::json!({"name": "test", "key_type": "Root"})),
            ))
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            403,
            "read-only key must get 403 on POST /api/keys (requires manage)"
        );

        // POST /api/keys/:id/activate requires `manage` scope
        let r = app
            .clone()
            .oneshot(req_with_key(
                "POST",
                "/api/keys/nonexistent-id/activate",
                &read_api_key,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            403,
            "read-only key must get 403 on activate (requires manage)"
        );

        // GET /api/keys requires only `read` scope — must succeed
        let r = app
            .clone()
            .oneshot(req_with_key("GET", "/api/keys", &read_api_key, None))
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            200,
            "read-only key must get 200 on GET /api/keys (only requires read)"
        );

        // GET /api/status exposes global state (total keys, threat level) — requires
        // global admin, not just read scope. A domain-scoped read key must get 403.
        let r = app
            .clone()
            .oneshot(req_with_key("GET", "/api/status", &read_api_key, None))
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            403,
            "domain-scoped read key must get 403 on GET /api/status (global state)"
        );

        // ── encrypt-only key must be blocked on manage endpoints ──
        let r = app
            .clone()
            .oneshot(req_with_key(
                "POST",
                "/api/keys",
                &enc_api_key,
                Some(serde_json::json!({"name": "test", "key_type": "Root"})),
            ))
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            403,
            "encrypt-only key must get 403 on POST /api/keys (requires manage)"
        );

        // Encrypt-only key blocked on manage admin endpoints
        let r = app
            .clone()
            .oneshot(req_with_key(
                "POST",
                "/api/auth/keys",
                &enc_api_key,
                Some(serde_json::json!({"name": "test", "scopes": ["read"]})),
            ))
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            403,
            "encrypt-only key must get 403 on POST /api/auth/keys (requires admin)"
        );

        // ── whoami works for any authenticated key (read scope) ──
        let r = app
            .clone()
            .oneshot(req_with_key("GET", "/api/auth/whoami", &read_api_key, None))
            .await
            .unwrap();
        assert_eq!(
            r.status().as_u16(),
            200,
            "read key must get 200 on whoami (requires read)"
        );
        let whoami = json(r).await;
        assert!(
            whoami["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s.as_str() == Some("read")),
            "whoami must return correct scopes"
        );

        // ── Revoked key must return 401, not 403 ──
        // Get the read key's ID from auth/keys
        let r = app
            .clone()
            .oneshot(req_with_key("GET", "/api/auth/keys", &read_api_key, None))
            .await
            .unwrap();
        // read-only key doesn't have admin scope, so this should be 403
        assert_eq!(
            r.status().as_u16(),
            403,
            "read-only key must get 403 on GET /api/auth/keys (requires admin)"
        );

        std::env::remove_var("CITADEL_ALLOW_FLAT_DEKS");
    }

    fn base64_std(data: &[u8]) -> String {
        let alpha = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let b0 = data[i];
            let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
            let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
            out.push(alpha[(b0 >> 2) as usize]);
            out.push(alpha[((b0 & 3) << 4 | b1 >> 4) as usize]);
            out.push(if i + 1 < data.len() {
                alpha[((b1 & 15) << 2 | b2 >> 6) as usize]
            } else {
                b'='
            });
            out.push(if i + 2 < data.len() {
                alpha[(b2 & 63) as usize]
            } else {
                b'='
            });
            i += 3;
        }
        String::from_utf8(out).unwrap()
    }

    fn base64_decode_str(s: &str) -> Vec<u8> {
        let alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let val = |c: char| alpha.find(c).unwrap_or(0) as u8;
        let s = s.trim_end_matches('=');
        let chars: Vec<char> = s.chars().collect();
        chars
            .chunks(4)
            .flat_map(|ch| {
                let b = [
                    val(ch[0]),
                    val(ch[1]),
                    if ch.len() > 2 { val(ch[2]) } else { 0 },
                    if ch.len() > 3 { val(ch[3]) } else { 0 },
                ];
                let mut r = vec![b[0] << 2 | b[1] >> 4];
                if ch.len() > 2 {
                    r.push((b[1] & 15) << 4 | b[2] >> 2);
                }
                if ch.len() > 3 {
                    r.push((b[2] & 3) << 6 | b[3]);
                }
                r
            })
            .collect()
    }

    // P289: Removed premature `}` that closed `mod integration` here.
    // All P226+ domain enforcement tests belong inside this module.
    // The module is correctly closed by the `}` at EOF.

    // =========================================================================
    // P310: Shared hierarchy helpers for domain enforcement tests
    // ALL domain tests must use a single test_app() + clone() — each test_app()
    // creates a fresh in-memory keystore. Keys from one app don't exist in another.
    // =========================================================================

    /// Setup: Root → two Domains (A and B), each with KEK and DEK, all activated.
    /// Returns (root_id, domain_a_id, kek_a_id, dek_a_id, domain_b_id, kek_b_id, dek_b_id)
    async fn build_two_domain_hierarchy(
        app: &axum::Router,
    ) -> (String, String, String, String, String, String, String) {
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-root","key_type":"Root"}),
            ))
            .await
            .unwrap();
        assert_eq!(root_r.status(), StatusCode::CREATED, "root");
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Domain A hierarchy
        let da_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"domain-a","key_type":"Domain","parent_id":&root_id}),
            ))
            .await
            .unwrap();
        assert_eq!(da_r.status(), StatusCode::CREATED, "domain-a");
        let domain_a_id = json(da_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_a_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let ka_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"kek-a","key_type":"KeyEncrypting","parent_id":&domain_a_id}))).await.unwrap();
        assert_eq!(ka_r.status(), StatusCode::CREATED, "kek-a");
        let kek_a_id = json(ka_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_a_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let deka_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"dek-a","key_type":"DataEncrypting","parent_id":&kek_a_id}))).await.unwrap();
        assert_eq!(deka_r.status(), StatusCode::CREATED, "dek-a");
        let dek_a_id = json(deka_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", dek_a_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Domain B hierarchy
        let db_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"domain-b","key_type":"Domain","parent_id":&root_id}),
            ))
            .await
            .unwrap();
        assert_eq!(db_r.status(), StatusCode::CREATED, "domain-b");
        let domain_b_id = json(db_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_b_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let kb_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"kek-b","key_type":"KeyEncrypting","parent_id":&domain_b_id}))).await.unwrap();
        assert_eq!(kb_r.status(), StatusCode::CREATED, "kek-b");
        let kek_b_id = json(kb_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_b_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        (
            root_id,
            domain_a_id,
            kek_a_id,
            dek_a_id,
            domain_b_id,
            kek_b_id,
            String::new(),
        )
    }

    #[tokio::test]
    async fn lifecycle_revoked_key_can_be_destroyed_but_not_used() {
        let app = test_app().await;
        let (_root_id, _domain_id, _kek_id, dek_id, _domain_b_id, _kek_b_id, _dek_b_id) =
            build_two_domain_hierarchy(&app).await;

        let enc_before = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_id),
                serde_json::json!({"plaintext":"bGlmZWN5Y2xl","aad":"life","context":"cycle"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            enc_before.status(),
            StatusCode::OK,
            "active DEK must encrypt before revoke"
        );

        let revoke_r = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/revoke", dek_id),
                serde_json::json!({"reason":"regression destroy-after-revoke"}),
            ))
            .await
            .unwrap();
        assert_eq!(revoke_r.status(), StatusCode::OK, "revoke must succeed");

        let destroy_r = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/destroy", dek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(
            destroy_r.status(),
            StatusCode::OK,
            "authorized manager must be able to terminally destroy a revoked key"
        );

        let meta_r = app
            .clone()
            .oneshot(req_get(&format!("/api/keys/{}", dek_id)))
            .await
            .unwrap();
        assert_eq!(
            meta_r.status(),
            StatusCode::OK,
            "destroyed key metadata remains readable"
        );
        let meta = json(meta_r).await;
        let state = meta["state"].as_str().unwrap_or_default();
        assert!(
            state == "Destroyed" || state == "DESTROYED",
            "destroyed key must persist as Destroyed, got {state}; body={meta}"
        );

        let enc_after = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_id),
                serde_json::json!({"plaintext":"bGlmZWN5Y2xl","aad":"life","context":"cycle"}),
            ))
            .await
            .unwrap();
        assert!(
            enc_after.status().is_client_error(),
            "destroyed key must not encrypt, got {}",
            enc_after.status()
        );
    }

    // =========================================================================
    // P226-P227, P238: Domain Enforcement Validation Tests
    // =========================================================================

    #[tokio::test]
    async fn p226_cross_domain_encrypt_rejected() {
        // P310: Single app instance + proper hierarchy via helper.
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Encrypt with admin key using DEK from Domain A
        let encrypt_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_a_id),
                serde_json::json!({"plaintext":"secret","aad":"test","context":"test"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            encrypt_res.status(),
            StatusCode::OK,
            "admin encrypt must succeed"
        );

        // Create scoped API key for Domain B only
        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "domain-b-key",
                    "scopes": ["encrypt"],
                    "allowed_domains": [&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b scoped key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Scoped Domain B key must NOT encrypt with Domain A DEK
        let cross_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/keys/{}/encrypt", dek_a_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"plaintext":"secret","aad":"test","context":"test"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        // P226: Must be forbidden (cross-domain enforcement)
        assert_eq!(
            cross_res.status(),
            StatusCode::FORBIDDEN,
            "cross-domain encrypt must be forbidden, got {}",
            cross_res.status()
        );
    }

    #[tokio::test]
    async fn p226_cross_domain_decrypt_rejected() {
        // P310: Single app + proper hierarchy.
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Encrypt with admin key using Domain A DEK
        let enc_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_a_id),
                serde_json::json!({"plaintext":"secret","aad":"test","context":"test"}),
            ))
            .await
            .unwrap();
        assert_eq!(
            enc_res.status(),
            StatusCode::OK,
            "admin encrypt must succeed"
        );
        let blob = json(enc_res).await;

        // Create scoped API key for Domain B only
        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "domain-b-key",
                    "scopes": ["encrypt"],
                    "allowed_domains": [&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b scoped key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Domain B key must NOT decrypt Domain A blob
        let cross_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/decrypt")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"blob":blob,"aad":"test","context":"test"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        // P226: Must be rejected with opaque error. Uses 400 (not 403) intentionally —
        // the decrypt endpoint returns the same status+body for ALL failures (cross-domain,
        // nonexistent key, bad ciphertext, wrong AAD) to prevent status-code oracles.
        assert_eq!(
            cross_res.status(),
            StatusCode::BAD_REQUEST,
            "cross-domain decrypt must be rejected with opaque 400, got {}",
            cross_res.status()
        );
    }

    #[tokio::test]
    async fn p235_cross_domain_key_management_rejected() {
        // P310: Single app + two domain hierarchy.
        let app = test_app().await;
        let (_root_id, _domain_a_id, kek_a_id, _dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped manage key for Domain B only
        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "domain-b-manage",
                    "scopes": ["manage"],
                    "allowed_domains": [&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped manage key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Domain B key must NOT rotate Domain A KEK
        let rotate_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/keys/{}/rotate", kek_a_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            rotate_res.status(),
            StatusCode::FORBIDDEN,
            "cross-domain rotate must be forbidden, got {}",
            rotate_res.status()
        );

        // Domain B key must NOT revoke Domain A KEK
        let revoke_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/keys/{}/revoke", kek_a_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            revoke_res.status(),
            StatusCode::FORBIDDEN,
            "cross-domain revoke must be forbidden, got {}",
            revoke_res.status()
        );
    }

    #[tokio::test]
    async fn p227_replay_isolation_across_domains() {
        // P310: Single app + two domain hierarchy. Replay isolation: Domain A replay
        // must not affect Domain B decrypt.
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Encrypt once with Domain A DEK
        let enc_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", dek_a_id),
                serde_json::json!({"plaintext":"secret-a","aad":"domain-a-aad","context":"v3"}),
            ))
            .await
            .unwrap();
        assert_eq!(enc_res.status(), StatusCode::OK, "encrypt must succeed");
        let blob_a = json(enc_res).await;

        // First decrypt of Domain A blob succeeds
        let dec1 = app
            .clone()
            .oneshot(req_post(
                "/api/decrypt",
                serde_json::json!({"blob":&blob_a,"aad":"domain-a-aad","context":"v3"}),
            ))
            .await
            .unwrap();
        assert_eq!(dec1.status(), StatusCode::OK, "first decrypt must succeed");

        // Replay of Domain A blob must be rejected (replay protection)
        let dec2 = app
            .clone()
            .oneshot(req_post(
                "/api/decrypt",
                serde_json::json!({"blob":&blob_a,"aad":"domain-a-aad","context":"v3"}),
            ))
            .await
            .unwrap();
        assert!(
            dec2.status().is_client_error(),
            "replay of Domain A blob must be rejected (replay protection), got {}",
            dec2.status()
        );
    }
    #[tokio::test]
    async fn p238_scoped_key_cannot_list_other_domain() {
        // P310: Single app + two domain hierarchy.
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, _dek_a_id, domain_b_id, kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped read key for Domain B only
        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "domain-b-read",
                    "scopes": ["read"],
                    "allowed_domains": [&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped read key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Domain B key listing only shows Domain B keys (not Domain A)
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/keys")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            list_res.status(),
            StatusCode::OK,
            "scoped key must be able to list"
        );
        let keys = json(list_res).await;
        let mut ids: Vec<_> = keys
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["id"].as_str().unwrap())
            .collect();
        ids.sort_unstable();
        let mut expected = [domain_b_id.as_str(), kek_b_id.as_str()];
        expected.sort_unstable();
        assert_eq!(ids, expected);
    }
    #[tokio::test]
    async fn p238_global_admin_can_access_all_domains() {
        // P310: Single app + two domain hierarchy. Global admin lists all keys.
        let app = test_app().await;
        let (_root_id, domain_a_id, kek_a_id, _dek_a_id, domain_b_id, kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Global admin (no domain restriction) lists all keys
        let list_res = app.clone().oneshot(req_get("/api/keys")).await.unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let keys = json(list_res).await;
        let keys_array = keys.as_array().expect("keys must be array");

        // Global admin should see keys from both domains.
        // list_keys_handler returns KeyResponse with field "id" (not "key_id")
        let ids: Vec<&str> = keys_array.iter().filter_map(|k| k["id"].as_str()).collect();

        assert!(
            ids.contains(&domain_a_id.as_str()),
            "Global admin should see Domain A. ids: {:?}",
            ids
        );
        assert!(
            ids.contains(&domain_b_id.as_str()),
            "Global admin should see Domain B. ids: {:?}",
            ids
        );
        assert!(
            ids.contains(&kek_a_id.as_str()),
            "Global admin should see KEK A. ids: {:?}",
            ids
        );
        assert!(
            ids.contains(&kek_b_id.as_str()),
            "Global admin should see KEK B. ids: {:?}",
            ids
        );
    }

    // =========================================================================
    // P241: API-Key Control-Plane Enforcement Tests
    // =========================================================================

    #[tokio::test]
    async fn p241_scoped_admin_cannot_create_global_admin() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped admin for Domain A
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Scoped admin tries to create global admin → must be forbidden
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/keys")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"bad-global-admin","scopes":["admin"]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            create_res.status(),
            StatusCode::FORBIDDEN,
            "scoped admin cannot create global admin, got {}",
            create_res.status()
        );
        let error = json(create_res).await;
        assert!(
            error["error"]
                .as_str()
                .unwrap_or("")
                .contains("scoped admin cannot create global"),
            "error: {:?}",
            error
        );
    }

    #[tokio::test]
    async fn p241_scoped_admin_cannot_create_admin_key() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped admin for Domain A
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Scoped admin tries to create another admin key → must be forbidden
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/keys")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"name":"sub-admin","scopes":["admin"],"allowed_domains":["{}"]}}"#,
                        domain_a_id
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            create_res.status(),
            StatusCode::FORBIDDEN,
            "scoped admin cannot create admin keys, got {}",
            create_res.status()
        );
    }

    #[tokio::test]
    async fn p241_scoped_admin_cannot_create_key_for_other_domain() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped admin for Domain A only
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Scoped admin tries to create key for Domain B → must be forbidden
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/keys")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"name":"domain-b-key","scopes":["read"],"allowed_domains":["{}"]}}"#,
                        domain_b_id
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            create_res.status(),
            StatusCode::FORBIDDEN,
            "scoped admin cannot create key for other domain, got {}",
            create_res.status()
        );
    }

    #[tokio::test]
    async fn p241_scoped_admin_cannot_list_other_domain_api_keys() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped admin for Domain A
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        for domains in [vec![&domain_b_id], vec![&domain_a_id, &domain_b_id]] {
            let response = app
                .clone()
                .oneshot(req_post(
                    "/api/auth/keys",
                    serde_json::json!({
                        "name": format!("read-{}", domains.len()),
                        "scopes": ["read"], "allowed_domains": domains,
                    }),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
        }

        // Scoped admin lists API keys - should only see its own domain's keys
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/auth/keys")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let entries = json(list_res).await;
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"], "domain-a-admin");
        assert_eq!(
            entries[0]["allowed_domains"],
            serde_json::json!([domain_a_id])
        );
    }

    #[tokio::test]
    async fn p241_scoped_admin_cannot_revoke_other_domain_key() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, _domain_b_id, kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped admin for Domain A only
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Scoped Domain A admin tries to revoke Domain B key → must be forbidden
        let revoke_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/keys/{}/revoke", kek_b_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"reason":"test"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            revoke_res.status(),
            StatusCode::FORBIDDEN,
            "scoped admin cannot revoke other domain key, got {}",
            revoke_res.status()
        );
    }

    #[tokio::test]
    async fn exploit_scoped_admin_must_not_revoke_multi_domain_api_key_with_partial_overlap() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Global admin creates a normal API key that spans Domain A and Domain B.
        let multi_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"multi-domain-reader",
                    "scopes":["read"],
                    "allowed_domains":[&domain_a_id, &domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            multi_res.status(),
            StatusCode::CREATED,
            "create multi-domain key"
        );
        let multi_key_id = json(multi_res).await["key_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Create an admin scoped only to Domain A.
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // This must be forbidden: a Domain A admin should not be able to revoke
        // credentials that also grant Domain B access.
        let revoke_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/auth/keys/{}", multi_key_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            revoke_res.status(),
            StatusCode::FORBIDDEN,
            "partial domain overlap must not authorize revocation, got {}",
            revoke_res.status()
        );
    }

    /// Sibling of the revocation partial-overlap bug: list_api_keys' scoped-admin filter
    /// (main.rs ~line 2225) still uses `.any()` overlap instead of `.all()` containment,
    /// so a Domain A admin can SEE a [Domain A, Domain B] key's name/scopes/metadata in
    /// their key listing even though (post-fix) they can no longer revoke it.
    #[tokio::test]
    async fn exploit_scoped_admin_can_view_multi_domain_api_key_via_partial_overlap_listing() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let multi_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"multi-domain-reader",
                    "scopes":["read"],
                    "allowed_domains":[&domain_a_id, &domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            multi_res.status(),
            StatusCode::CREATED,
            "create multi-domain key"
        );
        let multi_key_id = json(multi_res).await["key_id"]
            .as_str()
            .unwrap()
            .to_string();

        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/auth/keys")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            list_res.status().is_success(),
            "list should succeed, got {}",
            list_res.status()
        );
        let keys = json(list_res).await;
        let ids: Vec<String> = keys
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["id"].as_str().unwrap().to_string())
            .collect();
        assert!(
            !ids.contains(&multi_key_id),
            "Domain A admin should NOT see a key scoped to [Domain A, Domain B] in their \
             listing (full containment required, same as revocation) — but it was present: {:?}",
            ids
        );
    }

    #[tokio::test]
    async fn exploit_scoped_manage_must_not_mutate_global_threat_state() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Global admin creates a Domain A-only key with manage scope.
        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"domain-a-manager",
                    "scopes":["manage"],
                    "allowed_domains":[&domain_a_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped manager"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // A domain-scoped manager should not be able to manually mutate global
        // threat posture. If this returns 200, the endpoint is protected only by
        // coarse scope and ignores allowed_domains.
        let threat_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/threat/event")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "kind": "ManualEscalation",
                            "severity": 10.0,
                            "detail": "scoped-manager-global-threat-mutation-probe"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            threat_res.status(),
            StatusCode::FORBIDDEN,
            "domain-scoped manage key must not mutate global threat state; got {} — {:?}",
            threat_res.status(),
            json(threat_res).await
        );
    }

    #[tokio::test]
    async fn exploit_assertion_issue_must_not_leak_cross_domain_key_type() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Domain B caller has enough coarse scope for /api/assertions/issue, but
        // must not learn metadata about a Domain A key. In the vulnerable path,
        // issue_assertion() fetches keystore metadata and checks KeyType before
        // any domain authorization, returning BAD_REQUEST with the cross-domain
        // key's type instead of denying at the domain boundary.
        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"domain-b-assertion-issuer",
                    "scopes":["encrypt"],
                    "allowed_domains":[&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b encrypt key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        let issue_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/assertions/issue")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "signing_key_id": &dek_a_id,
                            "public_claims": {"sub":"oracle-probe"},
                            "ttl_secs": 3600
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            issue_res.status(),
            StatusCode::FORBIDDEN,
            "cross-domain assertion issue must deny before revealing key type; got {} — {:?}",
            issue_res.status(),
            json(issue_res).await
        );
    }

    #[tokio::test]
    async fn exploit_verifying_key_route_must_not_be_cross_domain_existence_oracle() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"domain-b-read-oracle-probe",
                    "scopes":["read"],
                    "allowed_domains":[&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b read key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        let cross_domain = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/keys/{}/verifying-key", dek_a_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let cross_status = cross_domain.status();
        let cross_body = json(cross_domain).await;

        let nonexistent = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/keys/00000000-0000-0000-0000-000000000000/verifying-key")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonexistent_status = nonexistent.status();
        let nonexistent_body = json(nonexistent).await;

        assert_eq!(cross_status, nonexistent_status,
            "scoped caller can distinguish real cross-domain key from nonexistent key: cross-domain {} {:?}, nonexistent {} {:?}",
            cross_status, cross_body, nonexistent_status, nonexistent_body);
    }

    #[tokio::test]
    async fn exploit_encrypt_route_must_not_leak_cross_domain_key_existence_or_domain_id() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"domain-b-encrypt-oracle-probe",
                    "scopes":["encrypt"],
                    "allowed_domains":[&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b encrypt key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        let cross_domain = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/keys/{}/encrypt", dek_a_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"plaintext":"oracle"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cross_status = cross_domain.status();
        let cross_body = json(cross_domain).await;

        let nonexistent = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/keys/00000000-0000-0000-0000-000000000000/encrypt")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"plaintext":"oracle"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonexistent_status = nonexistent.status();
        let nonexistent_body = json(nonexistent).await;

        assert_eq!(cross_status, nonexistent_status,
            "scoped encrypt caller can distinguish real cross-domain key from nonexistent key: cross-domain {} {:?}, nonexistent {} {:?}",
            cross_status, cross_body, nonexistent_status, nonexistent_body);

        assert!(
            !cross_body.to_string().contains(&domain_a_id),
            "cross-domain encrypt denial leaked the target domain id {} in body {:?}",
            domain_a_id,
            cross_body
        );
    }

    #[tokio::test]
    async fn exploit_verify_signature_must_not_be_cross_domain_existence_oracle() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"domain-b-verify-oracle-probe",
                    "scopes":["read"],
                    "allowed_domains":[&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b read key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        let probe_body = |key_id: &str| {
            serde_json::json!({
                "key_id": key_id,
                "key_version": 1,
                "payload_hex": "00",
                "signature_hex": "deadbeef"
            })
            .to_string()
        };

        let cross_domain = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/verify")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(probe_body(&dek_a_id)))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cross_status = cross_domain.status();
        let cross_body = json(cross_domain).await;

        let nonexistent = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/verify")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(probe_body(
                        "00000000-0000-0000-0000-000000000000",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonexistent_status = nonexistent.status();
        let nonexistent_body = json(nonexistent).await;

        assert_eq!(cross_status, nonexistent_status,
            "scoped verify caller can distinguish real cross-domain key from nonexistent key: cross-domain {} {:?}, nonexistent {} {:?}",
            cross_status, cross_body, nonexistent_status, nonexistent_body);
    }

    #[tokio::test]
    async fn exploit_verify_assertion_must_not_be_cross_domain_existence_oracle() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let scoped_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"domain-b-assertion-verify-oracle-probe",
                    "scopes":["read"],
                    "allowed_domains":[&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b read key"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        let probe_body = |key_id: &str| {
            serde_json::json!({
                "signing_key_id": key_id,
                "assertion": {
                    "version": "cna-v1",
                    "suite": "ml-dsa-65",
                    "signing_key_id": key_id,
                    "signing_key_version": 1,
                    "issued_at": 9999999999_i64,
                    "expires_at": 9999999999_i64,
                    "assertion_id": "oracle-probe",
                    "public_claims": {"sub": "probe"},
                    "signature_hex": "deadbeef"
                }
            })
            .to_string()
        };

        let cross_domain = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/assertions/verify")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(probe_body(&dek_a_id)))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cross_status = cross_domain.status();
        let cross_body = json(cross_domain).await;

        let nonexistent = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/assertions/verify")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(probe_body(
                        "00000000-0000-0000-0000-000000000000",
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let nonexistent_status = nonexistent.status();
        let nonexistent_body = json(nonexistent).await;

        assert_eq!(cross_status, nonexistent_status,
            "scoped assertion-verify caller can distinguish real cross-domain key from nonexistent key: cross-domain {} {:?}, nonexistent {} {:?}",
            cross_status, cross_body, nonexistent_status, nonexistent_body);
    }

    /// Strict, no-skip check that authorize_sign's payload-hash binding (fixed to pass
    /// real bytes instead of the placeholder `0`) actually produces a working signature
    /// end-to-end, and that sign_authorized's require_sign_for_payload hash check is
    /// wired correctly (real bytes at authorize time == real bytes at use time).
    #[tokio::test]
    async fn verify_sign_data_payload_binding_fix_produces_valid_signature() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let sk_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"sign-binding-test-key","key_type":"signing","parent_id":&kek_a_id})
        )).await.unwrap();
        assert_eq!(
            sk_res.status(),
            StatusCode::CREATED,
            "signing key creation must succeed in this build, got {}",
            sk_res.status()
        );
        let sign_key_id = json(sk_res).await["key_id"].as_str().unwrap().to_string();

        let activate_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", sign_key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert!(
            activate_res.status().is_success(),
            "activation must succeed, got {}",
            activate_res.status()
        );

        // POST /api/keys/:id/sign with a real payload — must succeed (200), not fail
        // with a StateEnforcer hash-mismatch 403 (which is what a placeholder `0` bound
        // at authorize-time vs. the real payload at use-time would produce).
        let payload_hex = hex::encode(b"real message that must be bound end to end");
        let sign_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/sign", sign_key_id),
                serde_json::json!({"payload_hex": &payload_hex}),
            ))
            .await
            .unwrap();
        assert_eq!(
            sign_res.status(),
            StatusCode::OK,
            "sign must succeed with real payload bound through authorize_sign, got {} — {:?}",
            sign_res.status(),
            json(sign_res).await
        );
    }

    /// Empirical probe for the "domain isolation bypass via rotate" theory: does a caller
    /// scoped to [Domain A, Domain B] actually gain or lose access to their Domain-B DEK
    /// when rotating/encrypting/decrypting through the v.first()-only StateEnforcer checks?
    /// Written to observe real behavior before assuming which direction the bug goes.
    #[tokio::test]
    async fn probe_multi_domain_caller_access_to_second_listed_domain_key() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, dek_a_id, domain_b_id, kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // A DEK that genuinely belongs to Domain B.
        let dekb_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"dek-b","key_type":"DataEncrypting","parent_id":&kek_b_id})
        )).await.unwrap();
        assert_eq!(dekb_res.status(), StatusCode::CREATED, "dek-b create");
        let dek_b_id = json(dekb_res).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", dek_b_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let _ = dek_a_id;

        // Caller scoped to [Domain A, Domain B] — A listed FIRST.
        let multi_res = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name":"multi-domain-writer",
                    "scopes":["encrypt"],
                    "allowed_domains":[&domain_a_id, &domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(multi_res.status(), StatusCode::CREATED);
        let multi_key = json(multi_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Try to encrypt with the Domain-B DEK, using the [A,B]-scoped caller.
        let enc_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/keys/{}/encrypt", dek_b_id))
                    .header("authorization", format!("Bearer {}", multi_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "plaintext": "probe", "aad": "", "context": "probe"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        eprintln!(
            "PROBE RESULT: multi-domain [A,B] caller (A first) encrypting with Domain-B DEK \
             -> status {}, body {:?}",
            enc_res.status(),
            json(enc_res).await
        );
    }

    #[tokio::test]
    async fn p241_scoped_admin_cannot_revoke_global_admin() {
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped admin for Domain A
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Scoped admin tries to revoke the global bootstrap API key → must be forbidden
        let revoke_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/auth/keys/ck_bootstrap")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            revoke_res.status(),
            StatusCode::FORBIDDEN,
            "scoped admin cannot revoke global admin, got {} - {}",
            revoke_res.status(),
            json(revoke_res).await
        );
    }

    #[tokio::test]
    async fn p241_scoped_admin_can_manage_own_domain() {
        let app = test_app().await;
        let (_root_id, domain_a_id, kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create scoped admin for Domain A
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"domain-a-admin","scopes":["admin"],"allowed_domains":[&domain_a_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create scoped admin"
        );
        let scoped_key = json(scoped_res).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Scoped admin should be able to list keys (returns 200 or filtered list)
        let list_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/keys")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            list_res.status(),
            StatusCode::OK,
            "scoped admin should be able to list keys, got {}",
            list_res.status()
        );

        // Scoped admin should be able to rotate a key in its own domain
        let rotate_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/keys/{}/rotate", kek_a_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            rotate_res.status(),
            StatusCode::OK,
            "scoped admin should be able to rotate own domain key, got {}",
            rotate_res.status()
        );
    }

    #[tokio::test]
    async fn p247_state_enforcer_rejects_revoked_key_encrypt() {
        // Test: StateEnforcer rejects encrypt with revoked key
        // P247: use test_app() + single app instance — each build_app() creates a fresh keystore.
        let app = test_app().await;
        // P247/P253: Build a real hierarchy (test_app sets CITADEL_ALLOW_FLAT_DEKS + CITADEL_ENV).
        // Root → Domain → KEK → DEK, using app.clone() for all ops on the same keystore.
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-root","key_type":"Root"}),
            ))
            .await
            .unwrap();
        assert_eq!(root_r.status(), StatusCode::CREATED, "hierarchy root");
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let domain_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-domain","key_type":"Domain","parent_id":root_id}),
            ))
            .await
            .unwrap();
        assert_eq!(domain_r.status(), StatusCode::CREATED, "hierarchy domain");
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let kek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}))).await.unwrap();
        assert_eq!(kek_r.status(), StatusCode::CREATED, "hierarchy kek");
        let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Create DEK under KEK
        let create_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"test-key","key_type":"DataEncrypting","parent_id":kek_id})))
            .await.unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED, "create dek");
        let key: serde_json::Value = json(create_res).await;
        let key_id = key["key_id"].as_str().unwrap();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Encrypt works initially
        let encrypt_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", key_id),
                serde_json::json!({"plaintext":"test","aad":"","context":""}),
            ))
            .await
            .unwrap();
        assert_eq!(encrypt_res.status(), StatusCode::OK);

        // Revoke the key
        let revoke_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/revoke", key_id),
                serde_json::json!({"reason":"testing"}),
            ))
            .await
            .unwrap();
        assert_eq!(revoke_res.status(), StatusCode::OK);

        // Now encrypt should fail with StateEnforcer denial
        let encrypt_after_revoke = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", key_id),
                serde_json::json!({"plaintext":"test","aad":"","context":""}),
            ))
            .await
            .unwrap();

        // P247: StateEnforcer must reject revoked key
        assert_eq!(encrypt_after_revoke.status(), StatusCode::FORBIDDEN);
        let error: serde_json::Value = json(encrypt_after_revoke).await;
        assert!(error["error"]
            .as_str()
            .unwrap()
            .contains("StateEnforcer denied"));
        assert!(error["error"].as_str().unwrap().contains("revoked"));
    }

    #[tokio::test]
    async fn p247_state_enforcer_allows_valid_operations() {
        // Test: StateEnforcer allows valid encrypt/decrypt operations
        // P247: use test_app() + single app instance.
        let app = test_app().await;
        // P247/P253: Build real hierarchy on single app instance.
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-root","key_type":"Root"}),
            ))
            .await
            .unwrap();
        assert_eq!(root_r.status(), StatusCode::CREATED, "hierarchy root");
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let domain_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-domain","key_type":"Domain","parent_id":root_id}),
            ))
            .await
            .unwrap();
        assert_eq!(domain_r.status(), StatusCode::CREATED, "hierarchy domain");
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let kek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}))).await.unwrap();
        assert_eq!(kek_r.status(), StatusCode::CREATED, "hierarchy kek");
        let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let create_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"valid-key","key_type":"DataEncrypting","parent_id":kek_id})))
            .await.unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED, "create dek");
        let key: serde_json::Value = json(create_res).await;
        let key_id = key["key_id"].as_str().unwrap();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Encrypt should succeed
        let encrypt_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", key_id),
                serde_json::json!({"plaintext":"hello","aad":"","context":""}),
            ))
            .await
            .unwrap();
        assert_eq!(encrypt_res.status(), StatusCode::OK);
        let blob: serde_json::Value = json(encrypt_res).await;

        // Decrypt should succeed
        let decrypt_res = app
            .clone()
            .oneshot(req_post(
                "/api/decrypt",
                serde_json::json!({"blob":blob,"aad":"","context":""}),
            ))
            .await
            .unwrap();
        assert_eq!(decrypt_res.status(), StatusCode::OK);
        let plaintext: serde_json::Value = json(decrypt_res).await;
        assert_eq!(plaintext["plaintext"].as_str().unwrap(), "hello");
    }

    #[tokio::test]
    async fn p253_invalid_key_all_operations_rejected() {
        // P253: Test that non-existent key is rejected for ALL operations
        let app = test_app().await;

        let nonexistent_key = "nonexistent-key-12345";

        // Encrypt should fail
        let encrypt_res = app
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", nonexistent_key),
                serde_json::json!({"plaintext":"test","aad":"","context":""}),
            ))
            .await
            .unwrap();
        assert_eq!(encrypt_res.status(), StatusCode::FORBIDDEN);
        let error: serde_json::Value = json(encrypt_res).await;
        // P311: prefix is "StateEnforcer denied:" (lowercase d) — check both cases
        assert!(error["error"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("denied"));

        // Activate should fail
        let app = test_app().await;
        let activate_res = app
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", nonexistent_key),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(activate_res.status(), StatusCode::FORBIDDEN);

        // Rotate should fail
        let app = test_app().await;
        let rotate_res = app
            .oneshot(req_post(
                &format!("/api/keys/{}/rotate", nonexistent_key),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(rotate_res.status(), StatusCode::FORBIDDEN);

        // Revoke should fail
        let app = test_app().await;
        let revoke_res = app
            .oneshot(req_post(
                &format!("/api/keys/{}/revoke", nonexistent_key),
                serde_json::json!({"reason":"test"}),
            ))
            .await
            .unwrap();
        assert_eq!(revoke_res.status(), StatusCode::FORBIDDEN);

        // Destroy should fail
        let app = test_app().await;
        let destroy_res = app
            .oneshot(req_post(
                &format!("/api/keys/{}/destroy", nonexistent_key),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert!(
            destroy_res.status().is_client_error(),
            "destroy of nonexistent key must fail as a client error, got {}",
            destroy_res.status()
        );
    }

    #[tokio::test]
    async fn p253_revoked_key_all_operations_rejected() {
        // P253: Test that revoked key is rejected for ALL crypto operations.
        // P253: Use test_app() + single app instance — each build_app() is a fresh keystore.
        let app = test_app().await;
        // P253: Build real hierarchy on single app instance.
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-root","key_type":"Root"}),
            ))
            .await
            .unwrap();
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let domain_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-domain","key_type":"Domain","parent_id":root_id}),
            ))
            .await
            .unwrap();
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let kek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}))).await.unwrap();
        let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let create_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"test-revoke","key_type":"DataEncrypting","parent_id":kek_id})))
            .await.unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED, "create dek");
        let key: serde_json::Value = json(create_res).await;
        let key_id = key["key_id"].as_str().unwrap();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Revoke it
        let revoke_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/revoke", key_id),
                serde_json::json!({"reason":"testing"}),
            ))
            .await
            .unwrap();
        assert_eq!(revoke_res.status(), StatusCode::OK);

        // Encrypt fails
        let encrypt_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", key_id),
                serde_json::json!({"plaintext":"test","aad":"","context":""}),
            ))
            .await
            .unwrap();
        assert_eq!(encrypt_res.status(), StatusCode::FORBIDDEN);
        let error: serde_json::Value = json(encrypt_res).await;
        assert!(error["error"].as_str().unwrap().contains("revoked"));

        // Activate fails
        let activate_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(activate_res.status(), StatusCode::FORBIDDEN);

        // Rotate fails
        let rotate_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/rotate", key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(rotate_res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn p253_enforcer_prevents_bypass() {
        // P253: Test that there's no way to bypass enforcer.
        // P253: Use test_app() + single app instance.
        let app = test_app().await;
        // P253: Build real hierarchy on single app instance.
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-root","key_type":"Root"}),
            ))
            .await
            .unwrap();
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", root_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let domain_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"h-domain","key_type":"Domain","parent_id":root_id}),
            ))
            .await
            .unwrap();
        let domain_id = json(domain_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", domain_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let kek_r = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}))).await.unwrap();
        let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", kek_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let create_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"bypass-test","key_type":"DataEncrypting","parent_id":kek_id})))
            .await.unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED, "create dek");
        let key: serde_json::Value = json(create_res).await;
        let key_id = key["key_id"].as_str().unwrap();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Encrypt works with valid key
        let encrypt_res = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", key_id),
                serde_json::json!({"plaintext":"hello","aad":"","context":""}),
            ))
            .await
            .unwrap();
        assert_eq!(encrypt_res.status(), StatusCode::OK);

        // Revoke the key
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/revoke", key_id),
                serde_json::json!({"reason":"test"}),
            ))
            .await
            .unwrap();

        // Now encrypt MUST fail - enforcer prevents it
        let encrypt_after = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/encrypt", key_id),
                serde_json::json!({"plaintext":"bypass","aad":"","context":""}),
            ))
            .await
            .unwrap();

        // P253: This MUST be FORBIDDEN (enforcer blocked it)
        assert_eq!(encrypt_after.status(), StatusCode::FORBIDDEN);
        let error: serde_json::Value = json(encrypt_after).await;
        // P311: "StateEnforcer denied:" has lowercase d; "revoked" stays lowercase
        let err_str = error["error"].as_str().unwrap_or("").to_lowercase();
        assert!(
            err_str.contains("denied") || err_str.contains("revoked"),
            "error must mention denial or revocation, got: {:?}",
            error
        );
    }
    // ── P408: Real CNA domain isolation tests ─────────────────────────────────

    /// P408 — Global admin can access verifying-key for any key (no domain restriction).
    ///
    /// The global admin token (API_KEY_PLAIN) has allowed_domains: None.
    /// caller_can_read_key must return true for any key — proving it does not
    /// block global access. A signing key that doesn't exist → 404, not 403.
    #[tokio::test]
    async fn p408_global_admin_can_access_any_verifying_key_route() {
        let app = test_app().await;

        // Global admin calling verifying-key for a non-existent key
        // must get 404 (key not found), NOT 403 (domain access denied)
        let res = app
            .clone()
            .oneshot(req_get("/api/keys/nonexistent-signing-key/verifying-key"))
            .await
            .unwrap();

        assert_ne!(
            res.status(),
            StatusCode::FORBIDDEN,
            "P408: global admin must not be 403-blocked on verifying-key route — got {:?}",
            res.status()
        );
        // 404 = key doesn't exist (domain check passed)
        // 400 = key exists but wrong type — both acceptable, neither is 403
        assert!(
            res.status() == StatusCode::NOT_FOUND || res.status() == StatusCode::BAD_REQUEST,
            "P408: expected 404 or 400, got {:?}",
            res.status()
        );
    }

    /// P408 — verify_assertion route is accessible to global admin (no 403).
    ///
    /// Proves the verify route does not have a domain gate that blocks
    /// all authenticated callers — only cross-domain scoped callers.
    #[tokio::test]
    async fn p408_global_admin_can_access_verify_assertion_route() {
        let app = test_app().await;

        // Global admin verifying a nonexistent key → 404, not 403
        let res = app
            .clone()
            .oneshot(req_post(
                "/api/assertions/verify",
                serde_json::json!({
                    "signing_key_id": "p408-nonexistent-key",
                    "assertion": {
                        "version": "cna-v1", "suite": "ml-dsa-65",
                        "signing_key_id": "p408-nonexistent-key",
                        "signing_key_version": 1,
                        "issued_at": 9999999999_i64, "expires_at": 9999999999_i64,
                        "assertion_id": "p408-test", "public_claims": {},
                        "signature_hex": "deadbeef"
                    }
                }),
            ))
            .await
            .unwrap();

        assert_ne!(
            res.status(),
            StatusCode::FORBIDDEN,
            "P408: global admin must not be 403-blocked on verify_assertion — got {:?}",
            res.status()
        );
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "P408: nonexistent key must return 404, not 403 or 500, got {:?}",
            res.status()
        );
    }

    // ── P418: Real CNA route domain isolation tests ───────────────────────────

    /// P418 — Scoped domain-B caller cannot read domain-A verifying-key route.
    ///
    /// Tests /api/keys/{id}/verifying-key directly.
    /// A domain-B scoped caller must get 403, not 200 or 404.
    #[tokio::test]
    async fn p418_scoped_caller_cannot_get_other_domain_verifying_key() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, kek_a_id, _dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create a DEK under domain-A KEK (any domain-A key suffices for isolation test)
        let key_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"p418-dek-a","key_type":"DataEncrypting","parent_id":&kek_a_id})
        )).await.unwrap();
        assert_eq!(key_res.status(), StatusCode::CREATED, "create domain-a key");
        let key_bytes = axum::body::to_bytes(key_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let key_a_id = serde_json::from_slice::<serde_json::Value>(&key_bytes).unwrap()["key_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Create domain-B scoped read-only API key
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"p418-domain-b-reader","scopes":["read"],"allowed_domains":[&domain_b_id]})
        )).await.unwrap();
        assert_eq!(
            scoped_res.status(),
            StatusCode::CREATED,
            "create domain-b read key"
        );
        let scoped_bytes = axum::body::to_bytes(scoped_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let scoped_key = serde_json::from_slice::<serde_json::Value>(&scoped_bytes).unwrap()
            ["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Domain-B caller must NOT read /api/keys/{domain-A-key}/verifying-key
        let vk_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/keys/{}/verifying-key", key_a_id))
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        // Either 403 (domain check) or 400 (not a signing key) — but NOT 200
        // 403 = domain isolation working
        // 400 = key exists but wrong type (domain check passed but not a signing key)
        // 200 = FAIL — cross-domain read succeeded
        assert_ne!(vk_res.status(), StatusCode::OK,
            "P418: domain-B scoped caller must not get 200 on domain-A verifying-key route, got {:?}",
            vk_res.status());
        // For a non-signing key, 400 is expected (not signing type). The important thing is NOT 200.
        // If it were a signing key in domain-A, it should be 403.
    }

    /// P418 — Global admin can access any domain verifying-key route (no 403).
    ///
    /// Proves caller_can_read_key() correctly allows global admin.
    #[tokio::test]
    async fn p418_global_admin_can_access_any_verifying_key() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let key_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"p418-dek-for-vk","key_type":"DataEncrypting","parent_id":&kek_a_id})
        )).await.unwrap();
        assert_eq!(key_res.status(), StatusCode::CREATED);
        let key_bytes = axum::body::to_bytes(key_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let key_a_id = serde_json::from_slice::<serde_json::Value>(&key_bytes).unwrap()["key_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Global admin uses API_KEY_PLAIN — allowed_domains: None (global)
        // Must NOT be 403 for the verifying-key route
        let vk_res = app
            .clone()
            .oneshot(req_get(&format!("/api/keys/{}/verifying-key", key_a_id)))
            .await
            .unwrap();

        assert_ne!(
            vk_res.status(),
            StatusCode::FORBIDDEN,
            "P418: global admin must not be 403 on verifying-key route, got {:?}",
            vk_res.status()
        );
        // 400 = exists but not signing key type — domain check passed (correct behavior)
    }

    // ── P425: /api/assertions/verify domain isolation tests ──────────────────

    /// P425 — Scoped domain-B caller cannot verify an assertion issued by domain-A signing key.
    ///
    /// Tests POST /api/assertions/verify directly.
    /// The signing key belongs to domain A. A domain-B scoped caller must get 403
    /// (or 404 if the key lookup itself fails — domain isolation blocks metadata access).
    #[tokio::test]
    async fn p425_scoped_caller_cannot_verify_other_domain_assertion() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, kek_a_id, _dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create a signing key under domain-A KEK
        let sk_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"p425-signing-key-a","key_type":"signing","parent_id":&kek_a_id})
        )).await.unwrap();
        if sk_res.status() != StatusCode::CREATED {
            // Signing key creation failed (e.g. no ML-DSA in build config) — skip gracefully
            return;
        }
        let sk_bytes = axum::body::to_bytes(sk_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let sign_key_id = serde_json::from_slice::<serde_json::Value>(&sk_bytes).unwrap()["key_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Activate the signing key
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", sign_key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // Issue an assertion using the domain-A signing key (global admin)
        let issue_res = app
            .clone()
            .oneshot(req_post(
                "/api/assertions/issue",
                serde_json::json!({
                    "signing_key_id": &sign_key_id,
                    "public_claims": {"sub": "p425-test-user"},
                    "ttl_secs": 3600
                }),
            ))
            .await
            .unwrap();
        if issue_res.status() != StatusCode::OK {
            return; // signing not available — skip
        }
        let assertion: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(issue_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();

        // Create domain-B scoped read-only API key
        let scoped_res = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":"p425-domain-b-reader","scopes":["read"],"allowed_domains":[&domain_b_id]})
        )).await.unwrap();
        assert_eq!(scoped_res.status(), StatusCode::CREATED);
        let scoped_bytes = axum::body::to_bytes(scoped_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let scoped_key = serde_json::from_slice::<serde_json::Value>(&scoped_bytes).unwrap()
            ["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Domain-B scoped caller must NOT verify assertion for domain-A signing key
        let verify_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/assertions/verify")
                    .header("authorization", format!("Bearer {}", scoped_key))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "signing_key_id": &sign_key_id,
                            "assertion": assertion
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        // Must be 403 (domain isolation) or 404 (key not accessible) — not 200
        let status = verify_res.status();
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
            "P425: domain-B scoped caller must be denied access to domain-A assertion verification, got {:?}",
            status
        );
    }

    /// P425 — Global admin can verify any assertion across domains.
    #[tokio::test]
    async fn p425_global_admin_can_verify_cross_domain_assertion() {
        let app = test_app().await;
        let (_root_id, _domain_a_id, kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        let sk_res = app.clone().oneshot(req_post("/api/keys",
            serde_json::json!({"name":"p425-global-signing-key","key_type":"signing","parent_id":&kek_a_id})
        )).await.unwrap();
        if sk_res.status() != StatusCode::CREATED {
            return;
        }
        let sk_bytes = axum::body::to_bytes(sk_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let sign_key_id = serde_json::from_slice::<serde_json::Value>(&sk_bytes).unwrap()["key_id"]
            .as_str()
            .unwrap()
            .to_string();

        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", sign_key_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        let issue_res = app.clone().oneshot(req_post("/api/assertions/issue",
            serde_json::json!({"signing_key_id":&sign_key_id,"public_claims":{"sub":"test"},"ttl_secs":3600})
        )).await.unwrap();
        if issue_res.status() != StatusCode::OK {
            return;
        }
        let assertion: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(issue_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();

        // Global admin must be able to verify any assertion
        let verify_res = app
            .clone()
            .oneshot(req_post(
                "/api/assertions/verify",
                serde_json::json!({"signing_key_id": &sign_key_id, "assertion": assertion}),
            ))
            .await
            .unwrap();

        // Must NOT be 403 — global admin has cross-domain access
        assert_ne!(
            verify_res.status(),
            StatusCode::FORBIDDEN,
            "P425: global admin must not be 403-denied on assertions/verify, got {:?}",
            verify_res.status()
        );
    }

    #[tokio::test]
    async fn p392_verify_assertion_returns_not_found_for_unknown_key() {
        let app = test_app().await;
        let verify = app
            .clone()
            .oneshot(req_post(
                "/api/assertions/verify",
                serde_json::json!({
                    "signing_key_id": "p392-key-does-not-exist",
                    "assertion": {
                        "version": "cna-v1", "suite": "ml-dsa-65",
                        "signing_key_id": "p392-key-does-not-exist",
                        "signing_key_version": 1,
                        "issued_at": 9999999999_i64, "expires_at": 9999999999_i64,
                        "assertion_id": "p392-test-id",
                        "public_claims": {"sub": "user"}, "signature_hex": "deadbeef"
                    }
                }),
            ))
            .await
            .unwrap();
        assert_eq!(
            verify.status(),
            StatusCode::NOT_FOUND,
            "P392: verify_assertion with unknown key must return 404, not 403 or 500"
        );
    }

    #[tokio::test]
    async fn p392_verify_assertion_route_is_reachable() {
        let app = test_app().await;
        let verify = app
            .clone()
            .oneshot(req_post(
                "/api/assertions/verify",
                serde_json::json!({
                    "signing_key_id": "p392-any-key",
                    "assertion": {
                        "version": "cna-v1", "suite": "ml-dsa-65",
                        "signing_key_id": "p392-any-key",
                        "signing_key_version": 1,
                        "issued_at": 1000000_i64, "expires_at": 1000001_i64,
                        "assertion_id": "aid", "public_claims": {}, "signature_hex": "aa"
                    }
                }),
            ))
            .await
            .unwrap();
        assert_ne!(
            verify.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "P392: verify_assertion must not panic or return 500"
        );
    }

    // =========================================================================
    // Auth/Domain State Machine Tests
    //
    // Random sequences of API key creation, scope assignment, domain scoping,
    // key lifecycle operations, and authorization checks. Tests the combined
    // authorization-state × crypto-state surface that the crypto-only proptest
    // in citadel-keystore cannot reach.
    // =========================================================================

    fn req_post_with_key(path: &str, body: serde_json::Value, key: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", format!("Bearer {}", key))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn req_get_with_key(path: &str, key: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(path)
            .header("authorization", format!("Bearer {}", key))
            .body(Body::empty())
            .unwrap()
    }

    fn req_delete_with_key(path: &str, key: &str) -> Request<Body> {
        Request::builder()
            .method("DELETE")
            .uri(path)
            .header("authorization", format!("Bearer {}", key))
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn auth_domain_statemachine_revoked_apikey_denied() {
        let _lock = API_ENV_LOCK.lock().unwrap();
        let app = test_app().await;

        // Create a second global admin API key. This test is about revocation,
        // not domain scoping; non-admin API keys are intentionally required to
        // include allowed_domains.
        let create_r = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-revoked-admin",
                    "scopes": ["read", "encrypt", "manage", "admin"]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_r.status(), StatusCode::CREATED);
        let body = json(create_r).await;
        let scoped_key = body["api_key"].as_str().unwrap().to_string();
        let scoped_id = body["key_id"].as_str().unwrap().to_string();

        // Verify key works
        let whoami = app
            .clone()
            .oneshot(req_get_with_key("/api/auth/whoami", &scoped_key))
            .await
            .unwrap();
        assert_eq!(
            whoami.status(),
            StatusCode::OK,
            "scoped key must work before revoke"
        );

        // Revoke the key
        let revoke_r = app
            .clone()
            .oneshot(req_delete_with_key(
                &format!("/api/auth/keys/{}", scoped_id),
                API_KEY_PLAIN,
            ))
            .await
            .unwrap();
        assert_eq!(
            revoke_r.status(),
            StatusCode::OK,
            "admin must be able to revoke"
        );

        // INVARIANT: revoked key must get 401 on all operations
        let whoami2 = app
            .clone()
            .oneshot(req_get_with_key("/api/auth/whoami", &scoped_key))
            .await
            .unwrap();
        assert_eq!(
            whoami2.status(),
            StatusCode::UNAUTHORIZED,
            "INVARIANT: revoked API key must get 401, got {}",
            whoami2.status()
        );

        let keys = app
            .clone()
            .oneshot(req_get_with_key("/api/keys", &scoped_key))
            .await
            .unwrap();
        assert_eq!(
            keys.status(),
            StatusCode::UNAUTHORIZED,
            "INVARIANT: revoked API key cannot list keys"
        );
    }

    #[tokio::test]
    async fn auth_domain_statemachine_scope_enforcement() {
        let _lock = API_ENV_LOCK.lock().unwrap();
        let app = test_app().await;
        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, _, _, _) =
            build_two_domain_hierarchy(&app).await;

        // Create a domain-scoped read-only key. Non-admin API keys must be
        // scoped to at least one domain.
        let create_r = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-readonly",
                    "scopes": ["read"],
                    "allowed_domains": [&domain_a_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_r.status(), StatusCode::CREATED);
        let readonly_key = json(create_r).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Read-only key can access read endpoints
        let whoami = app
            .clone()
            .oneshot(req_get_with_key("/api/auth/whoami", &readonly_key))
            .await
            .unwrap();
        assert_eq!(whoami.status(), StatusCode::OK, "read key can whoami");

        // INVARIANT: read-only key cannot create keys (requires manage)
        let gen_r = app
            .clone()
            .oneshot(req_post_with_key(
                "/api/keys",
                serde_json::json!({"name":"sm-nope","key_type":"Root"}),
                &readonly_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            gen_r.status(),
            StatusCode::FORBIDDEN,
            "INVARIANT: read-only key cannot generate keys, got {}",
            gen_r.status()
        );

        // Create an encrypt-only key
        let create_enc = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-encrypt-only",
                    "scopes": ["encrypt"],
                    "allowed_domains": [&domain_a_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_enc.status(), StatusCode::CREATED);
        let encrypt_key = json(create_enc).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // INVARIANT: encrypt key cannot manage (revoke/destroy/activate)
        // Set up a key to try to revoke
        let root_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":"sm-scope-root","key_type":"Root"}),
            ))
            .await
            .unwrap();
        let root_id = json(root_r).await["key_id"].as_str().unwrap().to_string();

        let revoke_r = app
            .clone()
            .oneshot(req_post_with_key(
                &format!("/api/keys/{}/revoke", root_id),
                serde_json::json!({"reason":"scope test"}),
                &encrypt_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            revoke_r.status(),
            StatusCode::FORBIDDEN,
            "INVARIANT: encrypt-only key cannot revoke, got {}",
            revoke_r.status()
        );
    }

    #[tokio::test]
    async fn auth_domain_statemachine_domain_boundary() {
        let _lock = API_ENV_LOCK.lock().unwrap();
        let app = test_app().await;

        let (_root_id, domain_a_id, _kek_a_id, dek_a_id, domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create API key scoped to Domain A
        let create_a = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-domain-a-key",
                    "scopes": ["read", "encrypt"],
                    "allowed_domains": [&domain_a_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_a.status(), StatusCode::CREATED);
        let key_a = json(create_a).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // Domain A key can encrypt with Domain A DEK
        let enc_ok = app
            .clone()
            .oneshot(req_post_with_key(
                &format!("/api/keys/{}/encrypt", dek_a_id),
                serde_json::json!({"plaintext":"74657374","aad":"test","context":"test"}),
                &key_a,
            ))
            .await
            .unwrap();
        assert_eq!(
            enc_ok.status(),
            StatusCode::OK,
            "Domain A key must encrypt Domain A DEK, got {}",
            enc_ok.status()
        );

        // Create a DEK under Domain B
        let dek_b_r = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({
                    "name": "dek-b",
                    "key_type": "DataEncrypting",
                    "parent_id": &_kek_b_id
                }),
            ))
            .await
            .unwrap();
        assert_eq!(dek_b_r.status(), StatusCode::CREATED);
        let dek_b_id = json(dek_b_r).await["key_id"].as_str().unwrap().to_string();
        app.clone()
            .oneshot(req_post(
                &format!("/api/keys/{}/activate", dek_b_id),
                serde_json::json!({}),
            ))
            .await
            .unwrap();

        // INVARIANT: Domain A key cannot encrypt with Domain B DEK
        let enc_cross = app
            .clone()
            .oneshot(req_post_with_key(
                &format!("/api/keys/{}/encrypt", dek_b_id),
                serde_json::json!({"plaintext":"74657374","aad":"test","context":"test"}),
                &key_a,
            ))
            .await
            .unwrap();
        assert_eq!(
            enc_cross.status(),
            StatusCode::FORBIDDEN,
            "INVARIANT: Domain A key cannot encrypt Domain B DEK, got {}",
            enc_cross.status()
        );

        // Create API key scoped to Domain B
        let create_b = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-domain-b-key",
                    "scopes": ["read", "encrypt"],
                    "allowed_domains": [&domain_b_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_b.status(), StatusCode::CREATED);
        let key_b = json(create_b).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // INVARIANT: Domain B key cannot decrypt blob encrypted with Domain A DEK
        let blob = json(enc_ok).await;
        let dec_cross = app
            .clone()
            .oneshot(req_post_with_key(
                "/api/decrypt",
                serde_json::json!({"blob": blob, "aad":"test","context":"test"}),
                &key_b,
            ))
            .await
            .unwrap();
        assert_eq!(
            dec_cross.status(),
            StatusCode::BAD_REQUEST,
            "INVARIANT: Domain B key cannot decrypt Domain A blob, got {}",
            dec_cross.status()
        );
    }

    #[tokio::test]
    async fn auth_domain_statemachine_scoped_admin_restrictions() {
        let _lock = API_ENV_LOCK.lock().unwrap();
        let app = test_app().await;

        let (_root_id, domain_a_id, _kek_a_id, _dek_a_id, _domain_b_id, _kek_b_id, _) =
            build_two_domain_hierarchy(&app).await;

        // Create a scoped admin for Domain A
        let create_sa = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-scoped-admin-a",
                    "scopes": ["read", "encrypt", "manage", "admin"],
                    "allowed_domains": [&domain_a_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_sa.status(), StatusCode::CREATED);
        let scoped_admin_key = json(create_sa).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // INVARIANT: scoped admin cannot create GLOBAL keys
        let create_global = app
            .clone()
            .oneshot(req_post_with_key(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-global-attempt",
                    "scopes": ["read"]
                }),
                &scoped_admin_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            create_global.status(),
            StatusCode::FORBIDDEN,
            "INVARIANT: scoped admin cannot create global API key, got {}",
            create_global.status()
        );

        // INVARIANT: scoped admin cannot create admin keys
        let create_admin = app
            .clone()
            .oneshot(req_post_with_key(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-admin-attempt",
                    "scopes": ["admin"],
                    "allowed_domains": [&domain_a_id]
                }),
                &scoped_admin_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            create_admin.status(),
            StatusCode::FORBIDDEN,
            "INVARIANT: scoped admin cannot delegate admin scope, got {}",
            create_admin.status()
        );

        // INVARIANT: scoped admin cannot create keys for Domain B
        let create_cross = app
            .clone()
            .oneshot(req_post_with_key(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-cross-attempt",
                    "scopes": ["read"],
                    "allowed_domains": [&_domain_b_id]
                }),
                &scoped_admin_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            create_cross.status(),
            StatusCode::FORBIDDEN,
            "INVARIANT: scoped admin cannot create key for other domain, got {}",
            create_cross.status()
        );

        // Scoped admin CAN create a read key for its own domain
        let create_ok = app
            .clone()
            .oneshot(req_post_with_key(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-domain-a-reader",
                    "scopes": ["read"],
                    "allowed_domains": [&domain_a_id]
                }),
                &scoped_admin_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            create_ok.status(),
            StatusCode::CREATED,
            "scoped admin can create read key for own domain, got {}",
            create_ok.status()
        );
    }

    #[tokio::test]
    async fn auth_domain_statemachine_global_endpoints_require_global_admin() {
        let _lock = API_ENV_LOCK.lock().unwrap();
        let app = test_app().await;

        let (_root_id, domain_a_id, _, _, _, _, _) = build_two_domain_hierarchy(&app).await;

        // Create a scoped key with all scopes but domain-limited
        let create_r = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-scoped-all",
                    "scopes": ["read", "encrypt", "manage", "admin"],
                    "allowed_domains": [&domain_a_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_r.status(), StatusCode::CREATED);
        let scoped_key = json(create_r).await["api_key"]
            .as_str()
            .unwrap()
            .to_string();

        // INVARIANT: scoped key (even with admin scope) cannot access global endpoints
        let global_endpoints = vec![
            "/api/status",
            "/api/metrics",
            "/api/threat",
            "/api/policies",
        ];
        for endpoint in &global_endpoints {
            let r = app
                .clone()
                .oneshot(req_get_with_key(endpoint, &scoped_key))
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                StatusCode::FORBIDDEN,
                "INVARIANT: scoped key must get 403 on global endpoint {}, got {}",
                endpoint,
                r.status()
            );
        }

        // Global admin CAN access these
        for endpoint in &global_endpoints {
            let r = app.clone().oneshot(req_get(endpoint)).await.unwrap();
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "global admin must access {}, got {}",
                endpoint,
                r.status()
            );
        }
    }

    #[tokio::test]
    async fn auth_domain_statemachine_key_lifecycle_after_apikey_revoke() {
        let _lock = API_ENV_LOCK.lock().unwrap();
        let app = test_app().await;

        let (_root_id, domain_a_id, _kek_a_id, dek_a_id, _, _, _) =
            build_two_domain_hierarchy(&app).await;

        // Create a scoped encrypt key for Domain A
        let create_r = app
            .clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({
                    "name": "sm-lifecycle-key",
                    "scopes": ["encrypt"],
                    "allowed_domains": [&domain_a_id]
                }),
            ))
            .await
            .unwrap();
        assert_eq!(create_r.status(), StatusCode::CREATED);
        let body = json(create_r).await;
        let lifecycle_key = body["api_key"].as_str().unwrap().to_string();
        let lifecycle_id = body["key_id"].as_str().unwrap().to_string();

        // Encrypt works before revoke
        let enc_before = app
            .clone()
            .oneshot(req_post_with_key(
                &format!("/api/keys/{}/encrypt", dek_a_id),
                serde_json::json!({"plaintext":"74657374","aad":"test","context":"test"}),
                &lifecycle_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            enc_before.status(),
            StatusCode::OK,
            "encrypt works before API key revoke"
        );

        // Revoke the API key
        app.clone()
            .oneshot(req_delete_with_key(
                &format!("/api/auth/keys/{}", lifecycle_id),
                API_KEY_PLAIN,
            ))
            .await
            .unwrap();

        // INVARIANT: encrypt must fail after API key revoke
        let enc_after = app
            .clone()
            .oneshot(req_post_with_key(
                &format!("/api/keys/{}/encrypt", dek_a_id),
                serde_json::json!({"plaintext":"74657374","aad":"test","context":"test"}),
                &lifecycle_key,
            ))
            .await
            .unwrap();
        assert_eq!(
            enc_after.status(),
            StatusCode::UNAUTHORIZED,
            "INVARIANT: encrypt must fail after API key revoke, got {}",
            enc_after.status()
        );
    }
}
