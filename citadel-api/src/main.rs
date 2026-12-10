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
//!   mac-sign / mac-verify - separate secret-dependent HMAC operations
//!   manage  - key lifecycle (generate, activate, rotate, revoke, destroy)
//!   admin   - all of the above + API key management
//!
//! Bootstrap:
//!   On first run, CITADEL_API_KEY or CITADEL_API_KEY_HASH creates the initial
//!   admin key. After that, manage keys via POST /api/auth/keys.

mod domain_authorization;
use domain_authorization::{authorize_domain_access, require_global_admin, Operation};
mod algorithm_contracts;
mod credential_admission;
mod credential_management;
#[cfg(test)]
use credential_management::{authorize_api_key_admin_action, ApiKeyAction};
use credential_management::{create_api_key, list_api_keys, revoke_api_key, whoami};
mod audit_recovery;
mod credential_conditions;
mod ecdsa_operations;
mod ed25519_operations;
mod key_versions;
mod mac_operations;
mod managed_aes;
mod metadata_retirement;
mod raw_gcm;
mod rotation_schedule;
mod rsa_oaep_operations;
mod version_destruction;
#[cfg(feature = "workload-tokens")]
mod workload_tokens;
use credential_conditions::ValidityWindow;
mod rate_limiter;
mod request_limits;
mod tenant_admission;
use credential_admission::{CredentialAdmission, MAX_ACTIVE_PER_CREDENTIAL};
#[cfg(test)]
use rate_limiter::valid_rate;
use rate_limiter::{cleanup_rate_limiter, rate_limit_config, RateLimiter};
use request_limits::{
    admission_middleware, rate_limit_middleware, request_body_middleware, MAX_IN_FLIGHT_REQUESTS,
};
#[cfg(test)]
use request_limits::{MAX_REQUEST_BODY_BYTES, REQUEST_DEADLINE};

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
#[cfg(test)]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(test)]
use std::time::Instant;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tower_http::cors::CorsLayer;
use zeroize::Zeroize;

mod scopes;
use scopes::{has_scope, required_scope, Scope};

// ---------------------------------------------------------------------------
// API Key Store
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApiKeyEntry {
    #[serde(default, skip_serializing_if = "ValidityWindow::is_unbounded")]
    validity: ValidityWindow,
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
    #[serde(skip_serializing_if = "ValidityWindow::is_unbounded")]
    validity: ValidityWindow,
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
        if store.keys.iter().any(|key| {
            (key.allowed_domains.is_none() && !key.scopes.contains(&Scope::Admin))
                || !key.conditions_supported()
        }) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid credential scope or time condition",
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
            let (revoked, policies) = history
                .credential_constraints(deployment)
                .inspect_err(|err| report_lookup("credential_checkpoint", err))?;
            for entry in &mut store.keys {
                let policy = entry.conditional_policy_digest()?;
                let matches = match (policies.get(&entry.id), policy.as_ref()) {
                    (None, None) => true,
                    (Some(expected), Some(actual)) => expected == actual,
                    _ => false,
                };
                if revoked.contains(&entry.id) || !matches {
                    entry.active = false;
                }
            }
        } else {
            for entry in &mut store.keys {
                if !entry.validity.is_unbounded() {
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
            k.usable_at(jiff::Timestamp::now()) && {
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
            .find(|entry| entry.id == auth.key_id && entry.usable_at(jiff::Timestamp::now()))
            .ok_or_else(|| Box::new(StatusCode::UNAUTHORIZED.into_response()))?;
        if !entry.scopes.contains(&Scope::Admin) {
            return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
        }
        Ok(AuthContext {
            validity: entry.validity,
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
                validity: k.validity,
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
            validity: ValidityWindow::default(),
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
            validity: entry.validity,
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

mod collections;
mod device_enrollment;
mod device_root;

struct AppState {
    rotation_scheduler: rotation_schedule::Scheduler,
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
    #[cfg(feature = "workload-tokens")]
    workload_verifier: Option<workload_tokens::Verifier>,
    credential_admission: CredentialAdmission,
    tenant_admission: tenant_admission::TenantAdmission,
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

// ---------------------------------------------------------------------------
// Auth context — injected into request extensions
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct AuthContext {
    validity: ValidityWindow,
    key_id: String,
    key_name: String,
    scopes: Vec<Scope>,
    /// P222/P223: Domain access control - None = global, Some([domains]) = scoped
    allowed_domains: Option<Vec<String>>,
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

            let credential = store.authenticate(&provided_hash);
            #[cfg(feature = "workload-tokens")]
            let workload = if credential.is_none() {
                state
                    .workload_verifier
                    .as_ref()
                    .and_then(|v| v.authenticate(provided, &store, &path, &method))
            } else {
                None
            };
            #[cfg(feature = "workload-tokens")]
            let credential = credential.or(workload.as_ref());
            match credential {
                Some(entry) => {
                    if !entry.validity.is_unbounded()
                        && !credential_conditions::supports_path(&path, &method)
                    {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(ApiError { error: "conditional credential requires a supported native record operation".into(), request_id: Some(new_request_id()) }),
                        ).into_response();
                    }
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
                        validity: entry.validity,
                        key_id: entry.id.clone(),
                        key_name: entry.name.clone(),
                        scopes: entry.scopes.clone(),
                        allowed_domains: entry.allowed_domains.clone(), // P222/P223
                    };
                    let key_id = entry.id.clone();
                    drop(store);

                    // Hold across body collection and endpoint execution. Dropping
                    // this future (including the outer deadline) returns capacity.
                    let _tenant_permit = match state.tenant_admission.acquire(&key_id) {
                        Ok(permit) => permit,
                        Err(tenant_admission::Denied::Unassigned) => {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(ApiError {
                                    error: "credential has no tenant admission assignment".into(),
                                    request_id: Some(new_request_id()),
                                }),
                            )
                                .into_response()
                        }
                        Err(tenant_admission::Denied::Busy) => {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                [(header::RETRY_AFTER, "1")],
                                Json(ApiError {
                                    error: "tenant active request capacity exhausted".into(),
                                    request_id: Some(new_request_id()),
                                }),
                            )
                                .into_response()
                        }
                    };
                    let Some(_credential_permit) = state.credential_admission.try_acquire(&key_id)
                    else {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(header::RETRY_AFTER, "1")],
                            Json(ApiError {
                                error: "active request capacity exhausted for this API key".into(),
                                request_id: Some(new_request_id()),
                            }),
                        )
                            .into_response();
                    };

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
    algorithm: Option<citadel_keystore::types::MacAlgorithm>,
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
    #[serde(default)]
    validity: ValidityWindow,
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
        "ecdsap256" | "ec-sign-p256-sha256" => Some(KeyType::EcdsaP256),
        "ecdsap384" | "ec-sign-p384-sha384" => Some(KeyType::EcdsaP384),
        "ed25519" | "ec-sign-ed25519" => Some(KeyType::Ed25519),
        "rsaoaep3072sha256" | "rsa-decrypt-oaep-3072-sha256" => Some(KeyType::RsaOaep3072Sha256),
        "signing" | "sign" => Some(KeyType::Signing),
        "mac" | "hmac" => Some(KeyType::Mac),
        "symmetric" | "aes" => Some(KeyType::Symmetric),
        "raw-aes128-gcm" | "rawaes128gcm" => Some(KeyType::RawAes128Gcm),
        "raw-aes256-gcm" | "rawaes256gcm" => Some(KeyType::RawAes256Gcm),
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
        KeyType::Signing | KeyType::EcdsaP256 | KeyType::EcdsaP384 | KeyType::Ed25519 => {
            Operation::CreateSigningKey
        } // P377: audit clarity
        KeyType::Mac => Operation::CreateMacKey,
        KeyType::Symmetric | KeyType::RawAes128Gcm | KeyType::RawAes256Gcm => {
            Operation::CreateSymmetricKey
        }
        KeyType::RsaOaep3072Sha256 => Operation::CreateAsymmetricDecryptKey,
    };

    // For KEK/DEK, authorize against parent domain
    let target_key = req.parent_id.as_ref().map(KeyId::new);
    if let Err(response) =
        authorize_domain_access(&state, &auth, operation, target_key.as_ref()).await
    {
        return response;
    }

    let policy = req
        .policy_id
        .map(|p| PolicyId::new(&p))
        .or_else(|| (kt == KeyType::Symmetric).then(|| PolicyId::new("default-managed-aes")))
        .or_else(|| {
            kt.raw_gcm_algorithm()
                .map(|_| PolicyId::new("default-raw-gcm"))
        });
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
    } else if req.algorithm.is_some() && kt != KeyType::Mac {
        Err("algorithm requires a MAC key".into())
    } else if kt == KeyType::Mac {
        match parent.clone() {
            None => Err("MAC keys require a parent KEK".into()),
            Some(parent) => state
                .keystore
                .generate_mac(&req.name, policy, parent, req.algorithm.unwrap_or_default())
                .await
                .map_err(|e| e.to_string()),
        }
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
        let response =
            credential_management::revoke_credential(&state, &auth, id.clone(), true).await;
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
        Ok(ctx) => credential_conditions::bound_context(&auth, ctx),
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
    let reader = credential_conditions::bound_context(auth, reader);
    let writer = credential_conditions::bound_context(auth, writer);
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
        Ok(ctx) => credential_conditions::bound_context(auth, ctx),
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

    if kv.disabled || kv.is_destroyed() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"key version unavailable"})),
        )
            .into_response();
    }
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
// Bootstrap
// ---------------------------------------------------------------------------

fn create_keystore(data_dir: &str, device: Option<Arc<DeviceRootProvider>>) -> Keystore {
    let replay_binding = std::path::Path::new(data_dir).join("postgres-replay-binding.json");
    let postgres_bound = match std::fs::symlink_metadata(replay_binding) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => {
            eprintln!("[FATAL] Cannot inspect retained PostgreSQL replay binding");
            std::process::exit(1);
        }
    };
    if postgres_bound && std::env::var("CITADEL_REPLAY_STORE").as_deref() != Ok("postgres") {
        eprintln!("[FATAL] Enrolled PostgreSQL replay store cannot switch replay providers");
        std::process::exit(1);
    }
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
        audit_recovery::open(
            &audit_path,
            std::env::var_os("CITADEL_AUDIT_CHECKPOINT_PATH"),
        )
        .unwrap_or_else(|error| {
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
        Ok("postgres") => {
            #[cfg(not(feature = "postgres-backend"))]
            {
                eprintln!("[FATAL] PostgreSQL replay requires the postgres-backend feature");
                std::process::exit(1);
            }
            #[cfg(feature = "postgres-backend")]
            match citadel_keystore::postgres_replay::PostgresReplayStore::from_env() {
                Ok(store) => {
                    if let Err(error) = store.bind_data_directory(std::path::Path::new(data_dir)) {
                        eprintln!("[FATAL] PostgreSQL replay startup failed: {error}");
                        std::process::exit(1);
                    }
                    ks.set_replay_store(Box::new(store));
                }
                Err(error) => {
                    eprintln!("[FATAL] PostgreSQL replay startup failed: {error}");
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
                "[FATAL] Unknown CITADEL_REPLAY_STORE value: '{}'. Use 'file', 'redis' or 'postgres'.",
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
    ks.register_policy(KeyPolicy::raw_gcm(
        raw_gcm::configured_limit().expect("invalid raw AES-GCM configuration"),
    ));
    ks.register_policy(KeyPolicy::managed_symmetric(
        managed_aes::configured_limit().expect("invalid managed AES configuration"),
    ));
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
            validity: ValidityWindow::default(),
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
    let data_dir = std::env::var("CITADEL_DATA_DIR").unwrap_or_else(|_| "./citadel-data".into());
    let (rate_rps, rate_burst) = rate_limit_config(
        std::env::var("CITADEL_RATE_LIMIT_RPS"),
        std::env::var("CITADEL_RATE_LIMIT_BURST"),
    )
    .expect("invalid rate limiter configuration");
    build_app_for_store(data_dir, rate_rps, rate_burst).await
}

async fn build_app_for_store(data_dir: String, rate_rps: f64, rate_burst: u32) -> Router {
    #[cfg(not(target_os = "linux"))]
    assert!(
        std::env::var_os("CITADEL_REQUIRE_CUSTODY_APPROVAL").is_none(),
        "custody approval requires Linux"
    );
    std::fs::create_dir_all(&data_dir).expect("cannot create data directory");
    citadel_keystore::backup::ensure_native_ready(std::path::Path::new(&data_dir))
        .expect("native recovery is incomplete");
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

    let tenant_admission =
        tenant_admission::TenantAdmission::configured().expect("invalid tenant admission policy");
    #[cfg(feature = "workload-tokens")]
    let workload_verifier =
        workload_tokens::Verifier::configured().expect("invalid workload trust");
    #[cfg(not(feature = "workload-tokens"))]
    assert!(
        std::env::var_os("CITADEL_WORKLOAD_TRUST_JSON").is_none(),
        "workload trust requires the workload-tokens build feature"
    );
    let device_root = device_root::configured().expect("invalid device custody configuration");
    #[cfg(target_os = "linux")]
    let store_directory_lease =
        device_enrollment::enter(std::path::Path::new(&data_dir), device_root.as_deref())
            .expect("device custody enrollment denied");
    #[cfg(not(target_os = "linux"))]
    device_enrollment::check(std::path::Path::new(&data_dir), device_root.as_deref())
        .expect("device custody enrollment denied");
    // Acquire the process-lifetime writer lease before bootstrap or keystore
    // initialization can append audit events or reconcile persisted metadata.
    let collections = collections::Store::open(std::path::Path::new(&data_dir))
        .expect("invalid resource collections");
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
    let rotation_scheduler = rotation_schedule::Scheduler::configured(&ks)
        .await
        .expect("invalid scheduled rotation configuration or persisted schedules");
    let state: Shared = Arc::new(AppState {
        rotation_scheduler,
        collections,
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
        tenant_admission,
        #[cfg(feature = "workload-tokens")]
        workload_verifier,
        credential_admission: CredentialAdmission::new(
            MAX_ACTIVE_PER_CREDENTIAL,
            MAX_IN_FLIGHT_REQUESTS,
        ),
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
    rotation_schedule::start(&state);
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
        .route(
            "/api/v2/kms/keys/:id/retention",
            get(metadata_retirement::get_inventory).post(metadata_retirement::change_inventory),
        )
        .route(
            "/api/v2/kms/keys/:id/retirement",
            get(metadata_retirement::get_retirement).post(metadata_retirement::retire),
        )
        .route(
            "/api/v2/kms/algorithms",
            get(algorithm_contracts::algorithms),
        )
        .route("/api/v2/kms/keys/:id/mac-sign", post(mac_operations::sign))
        .route(
            "/api/v2/kms/keys/:id/asymmetric-decrypt",
            post(rsa_oaep_operations::decrypt),
        )
        .route(
            "/api/v2/kms/keys/:id/sign-message",
            post(ed25519_operations::sign),
        )
        .route(
            "/api/v2/kms/keys/:id/sign-digest",
            post(ecdsa_operations::sign),
        )
        .route("/api/v2/kms/keys/:id/raw-encrypt", post(raw_gcm::encrypt))
        .route("/api/v2/kms/keys/:id/raw-decrypt", post(raw_gcm::decrypt))
        .route(
            "/api/v2/kms/keys/:id/symmetric-encrypt",
            post(managed_aes::encrypt),
        )
        .route(
            "/api/v2/kms/keys/:id/symmetric-decrypt",
            post(managed_aes::decrypt),
        )
        .route(
            "/api/v2/kms/keys/:id/mac-verify",
            post(mac_operations::verify),
        )
        .route(
            "/api/v2/kms/keys/:id/versions/:version/public-key",
            get(algorithm_contracts::public_key),
        )
        .route("/", get(dashboard))
        .route("/health", get(health))
        .route("/api/status", get(get_status))
        .route("/api/metrics", get(get_metrics))
        .route("/api/keys", get(list_keys_handler).post(generate_key))
        .route("/api/keys/:id", get(get_key))
        .route("/api/v2/kms/keys/:id/versions", get(key_versions::list))
        .route(
            "/api/v2/kms/keys/:id/primary",
            get(key_versions::get_primary).post(key_versions::set_primary),
        )
        .route("/api/v2/kms/keys/:id/rotate", post(key_versions::rotate))
        .route(
            "/api/v2/kms/keys/:id/rotation-schedule/cancel",
            post(rotation_schedule::cancel),
        )
        .route(
            "/api/v2/kms/keys/:id/rotation-schedule",
            get(rotation_schedule::get).post(rotation_schedule::create),
        )
        .route(
            "/api/v2/kms/keys/:id/versions/:version",
            get(key_versions::get),
        )
        .route(
            "/api/v2/kms/keys/:id/versions/:version/state",
            post(key_versions::set_version_state),
        )
        .route(
            "/api/v2/kms/keys/:id/versions/:version/destruction",
            get(version_destruction::get).post(version_destruction::change),
        )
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
    if args.first().map(String::as_str) == Some("--init-postgres-catalog") {
        #[cfg(not(feature = "postgres-backend"))]
        {
            eprintln!("[FATAL] PostgreSQL metadata requires the postgres-backend feature");
            std::process::exit(1);
        }
        #[cfg(feature = "postgres-backend")]
        match collections::initialize_postgres_catalog() {
            Ok(()) => return,
            Err(error) => {
                eprintln!("[FATAL] PostgreSQL catalog initialization failed: {error}");
                std::process::exit(1);
            }
        }
    }
    if args.first().map(String::as_str) == Some("--init-postgres-replay") {
        #[cfg(not(feature = "postgres-backend"))]
        {
            eprintln!("[FATAL] PostgreSQL replay requires the postgres-backend feature");
            std::process::exit(1);
        }
        #[cfg(feature = "postgres-backend")]
        {
            let result = std::env::var("CITADEL_POSTGRES_URL")
                .map_err(|_| "CITADEL_POSTGRES_URL is required".to_string())
                .and_then(|connection| {
                    let namespace = std::env::var("CITADEL_POSTGRES_REPLAY_NAMESPACE")
                        .map_err(|_| "CITADEL_POSTGRES_REPLAY_NAMESPACE is required".to_string())?;
                    citadel_keystore::postgres_replay::PostgresReplayStore::initialize(
                        &connection,
                        &namespace,
                    )
                    .map_err(|error| error.to_string())
                });
            match result {
                Ok(()) => return,
                Err(error) => {
                    eprintln!("[FATAL] PostgreSQL replay initialization failed: {error}");
                    std::process::exit(1);
                }
            }
        }
    }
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

#[cfg(test)]
mod integration;
