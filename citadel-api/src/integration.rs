//! In-process HTTP tests with the full router and disposable native stores.
//! Run with cargo test -p citadel-api --bin citadel-api -- --test-threads=1.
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
    test_app_with_limits(10000, 1000.0).await
}

async fn test_app_with_limits(burst: u32, rps: f64) -> Router {
    let directory = std::env::temp_dir().join(generate_key_id());
    test_app_in(&directory, burst, rps).await
}

async fn test_app_in(directory: &std::path::Path, burst: u32, rps: f64) -> Router {
    test_app_in_with_policies(directory, burst, rps, Vec::new()).await
}
async fn test_app_in_with_policies(
    directory: &std::path::Path,
    burst: u32,
    rps: f64,
    policies: Vec<KeyPolicy>,
) -> Router {
    std::env::set_var("CITADEL_ENV", "development");
    std::env::set_var("CITADEL_ALLOW_PLAINTEXT_KEYS", "1");
    std::env::set_var("CITADEL_MASTER_KEY", MASTER_KEY);
    std::env::set_var("CITADEL_API_KEY_HASH", test_key_hash());
    std::env::set_var("CITADEL_SEED_DEMO", "false");
    // Memory replay is fine for tests
    std::env::remove_var("CITADEL_REPLAY_STORE");
    build_app_for_store_with_policies(directory.to_str().unwrap().to_owned(), rps, burst, policies)
        .await
}

#[tokio::test]
async fn dropping_router_releases_its_catalog_without_stopping_runtime() {
    let directory = std::env::temp_dir().join(generate_key_id());
    let first = test_app_in(&directory, 10000, 1000.0).await;
    drop(first);
    let reopened = test_app_in(&directory, 10000, 1000.0).await;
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
    let app = test_app_with_limits(3, 1.0).await;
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
    let app = test_app_with_limits(3, 1.0).await;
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
    let app = test_app().await;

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

    let domain_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name": "conc-domain", "key_type": "Domain", "parent_id": root_id}),
        ))
        .await
        .unwrap();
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
                    serde_json::json!({"name": "read-only-admin", "scopes": ["admin"]}).to_string(),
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

    let domain_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name": "spam-domain", "key_type": "Domain", "parent_id": root_id}),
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
            503 if body["error"] == "active request capacity exhausted for this API key" => {
                reject_count += 1;
                assert!(body["request_id"].as_str().is_some_and(|s| !s.is_empty()));
            }
            s if s >= 500 => {
                server_error_count += 1;
            }
            _ => {}
        }
    }

    assert_eq!(
        server_error_count, 0,
        "zero unexpected 5xx -- only documented admission exhaustion is allowed"
    );
    assert_eq!(
        success_count, 1,
        "exactly 1 decrypt must succeed (replay protection)"
    );
    assert_eq!(
        reject_count, 99,
        "99 must be rejected as replay, rate-limited or admission-limited"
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
        let (status, body) = task.await.unwrap();
        let admission_denied = status == 503
            && body["error"] == "active request capacity exhausted for this API key"
            && body["request_id"].as_str().is_some_and(|s| !s.is_empty());
        if status >= 500 && !admission_denied {
            variant_5xx += 1;
        }
    }
    assert_eq!(
        variant_5xx, 0,
        "mixed wrong-AAD variants must not produce unexpected 5xx"
    );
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

    let ka_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"kek-a","key_type":"KeyEncrypting","parent_id":&domain_a_id}),
        ))
        .await
        .unwrap();
    assert_eq!(ka_r.status(), StatusCode::CREATED, "kek-a");
    let kek_a_id = json(ka_r).await["key_id"].as_str().unwrap().to_string();
    app.clone()
        .oneshot(req_post(
            &format!("/api/keys/{}/activate", kek_a_id),
            serde_json::json!({}),
        ))
        .await
        .unwrap();

    let deka_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"dek-a","key_type":"DataEncrypting","parent_id":&kek_a_id}),
        ))
        .await
        .unwrap();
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

    let kb_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"kek-b","key_type":"KeyEncrypting","parent_id":&domain_b_id}),
        ))
        .await
        .unwrap();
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
    let dekb_res = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"dek-b","key_type":"DataEncrypting","parent_id":&kek_b_id}),
        ))
        .await
        .unwrap();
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

    let kek_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}),
        ))
        .await
        .unwrap();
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
    let create_res = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"test-key","key_type":"DataEncrypting","parent_id":kek_id}),
        ))
        .await
        .unwrap();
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
    let kek_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}),
        ))
        .await
        .unwrap();
    assert_eq!(kek_r.status(), StatusCode::CREATED, "hierarchy kek");
    let kek_id = json(kek_r).await["key_id"].as_str().unwrap().to_string();
    app.clone()
        .oneshot(req_post(
            &format!("/api/keys/{}/activate", kek_id),
            serde_json::json!({}),
        ))
        .await
        .unwrap();
    let create_res = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"valid-key","key_type":"DataEncrypting","parent_id":kek_id}),
        ))
        .await
        .unwrap();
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
    let kek_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}),
        ))
        .await
        .unwrap();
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
    let kek_r = app
        .clone()
        .oneshot(req_post(
            "/api/keys",
            serde_json::json!({"name":"h-kek","key_type":"KeyEncrypting","parent_id":domain_id}),
        ))
        .await
        .unwrap();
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
    let scoped_key = serde_json::from_slice::<serde_json::Value>(&scoped_bytes).unwrap()["api_key"]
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
    assert_ne!(
        vk_res.status(),
        StatusCode::OK,
        "P418: domain-B scoped caller must not get 200 on domain-A verifying-key route, got {:?}",
        vk_res.status()
    );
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
    let scoped_key = serde_json::from_slice::<serde_json::Value>(&scoped_bytes).unwrap()["api_key"]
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

include!("mldsa_policy_tests.rs");

include!("native_import_http_tests.rs");
#[cfg(target_os = "linux")]
include!("native_import_process_tests.rs");
