/// Public router contract for ML-DSA policy and operation accounting.
mod mldsa_policy_contract {
    use super::*;

    fn limited_policy(limit: u64) -> KeyPolicy {
        let mut policy = KeyPolicy::default_dek();
        policy.id = citadel_keystore::PolicyId::new("test-mldsa-budget");
        policy.applies_to = vec![KeyType::Signing];
        policy.rotation_triggers.clear();
        policy.max_lifetime = None;
        policy.enforce_cryptoperiod = false;
        policy.max_usage_count = Some(limit);
        policy
    }

    async fn call(
        app: &Router,
        token: &str,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("authorization", auth(token))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        (response.status(), json(response).await)
    }
    async fn generate(
        app: &Router,
        kind: &str,
        parent: Option<&str>,
        policy: Option<&str>,
    ) -> String {
        let mut body = serde_json::json!({"name":"policy-invoice","key_type":kind});
        if let Some(parent) = parent {
            body["parent_id"] = parent.into();
        }
        if let Some(policy) = policy {
            body["policy_id"] = policy.into();
        }
        let (status, value) = call(app, API_KEY_PLAIN, "/api/keys", body).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let key = value["key_id"].as_str().unwrap().to_owned();
        let (status, value) = call(
            app,
            API_KEY_PLAIN,
            &format!("/api/keys/{key}/activate"),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        key
    }
    async fn fixture(
        policies: Vec<KeyPolicy>,
        selected: &str,
    ) -> (tempfile::TempDir, Router, String, String) {
        let directory = tempfile::tempdir().unwrap();
        let (app, key, signer) = fixture_in(directory.path(), policies, selected).await;
        (directory, app, key, signer)
    }
    async fn fixture_in(
        directory: &std::path::Path,
        policies: Vec<KeyPolicy>,
        selected: &str,
    ) -> (Router, String, String) {
        let app = test_app_in_with_policies(directory, 10000, 1000.0, policies).await;
        let top = generate(&app, "Root", None, None).await;
        let domain = generate(&app, "Domain", Some(&top), None).await;
        let kek = generate(&app, "KeyEncrypting", Some(&domain), None).await;
        let key = generate(&app, "Signing", Some(&kek), Some(selected)).await;
        let (status,value) = call(&app,API_KEY_PLAIN,"/api/auth/keys",serde_json::json!({"name":"invoice-signer","scopes":["sign"],"allowed_domains":[domain]})).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let signer = value["api_key"].as_str().unwrap().to_owned();
        (app, key, signer)
    }
    async fn usage(app: &Router, key: &str) -> u64 {
        let response = app
            .clone()
            .oneshot(req_get(&format!("/api/keys/{key}")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        json(response).await["usage_count"].as_u64().unwrap()
    }
    fn payload() -> serde_json::Value {
        serde_json::json!({"payload_hex":hex::encode(b"public invoice 317\0USD\xff")})
    }

    #[tokio::test]
    async fn missing_and_inapplicable_signing_policies_withhold_results() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut outcomes = Vec::new();
        for selected in ["missing-signing-policy", "default-dek"] {
            let (_directory, app, key, signer) = fixture(vec![], selected).await;
            let (status, value) =
                call(&app, &signer, &format!("/api/keys/{key}/sign"), payload()).await;
            outcomes.push((
                selected,
                status,
                value.get("signature_hex").is_some(),
                usage(&app, &key).await,
            ));
        }
        assert!(
            outcomes
                .iter()
                .all(|(_, status, released, count)| *status != StatusCode::OK
                    && !released
                    && *count == 0),
            "{outcomes:?}"
        );
    }

    #[tokio::test]
    async fn concurrent_public_signing_obeys_one_shared_budget() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (_directory, app, key, signer) =
            fixture(vec![limited_policy(3)], "test-mldsa-budget").await;
        let mut jobs = Vec::new();
        for _ in 0..8 {
            let app = app.clone();
            let key = key.clone();
            let token = signer.clone();
            jobs.push(tokio::spawn(async move {
                call(&app, &token, &format!("/api/keys/{key}/sign"), payload()).await
            }));
        }
        let mut allowed = 0;
        for job in jobs {
            let (status, value) = job.await.unwrap();
            if status == StatusCode::OK {
                assert_eq!(
                    hex::decode(value["signature_hex"].as_str().unwrap())
                        .unwrap()
                        .len(),
                    3309
                );
                allowed += 1;
            } else {
                assert!(value.get("signature_hex").is_none());
            }
        }
        assert_eq!(
            allowed, 3,
            "eight concurrent authorized requests share the key budget"
        );
        assert_eq!(usage(&app, &key).await, 3);
    }

    #[tokio::test]
    async fn failed_signatures_rotation_and_restart_retain_budget() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let policy = limited_policy(3);
        let (directory, app, key, signer) =
            fixture(vec![policy.clone()], "test-mldsa-budget").await;
        let endpoint = format!("/api/keys/{key}/sign");
        let (status, value) = call(
            &app,
            &signer,
            &endpoint,
            serde_json::json!({"payload_hex":"zz"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(value.get("signature_hex").is_none());
        assert_eq!(usage(&app, &key).await, 0);
        let (status, value) = call(&app, "invalid-credential", &endpoint, payload()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(value.get("signature_hex").is_none());
        assert_eq!(usage(&app, &key).await, 0);
        let (status, signed) = call(&app, &signer, &endpoint, payload()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(usage(&app, &key).await, 1);
        let state_path = format!("/api/v2/kms/keys/{key}/versions/1/state");
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            &state_path,
            serde_json::json!({"disabled":true,"expected_revision":0}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (status, value) = call(&app, &signer, &endpoint, payload()).await;
        assert_ne!(status, StatusCode::OK);
        assert!(value.get("signature_hex").is_none());
        assert_eq!(usage(&app, &key).await, 1);
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            &state_path,
            serde_json::json!({"disabled":false,"expected_revision":1}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            &format!("/api/keys/{key}/rotate"),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(usage(&app, &key).await, 1);
        let (status, second) = call(&app, &signer, &endpoint, payload()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["key_version"], 2);
        assert_eq!(usage(&app, &key).await, 2);
        drop(app);
        let app = test_app_in_with_policies(directory.path(), 10000, 1000.0, vec![policy]).await;
        assert_eq!(usage(&app, &key).await, 2);
        let (status, _) = call(&app, &signer, &endpoint, payload()).await;
        assert_eq!(status, StatusCode::OK);
        let (status, denied) = call(&app, &signer, &endpoint, payload()).await;
        assert_ne!(status, StatusCode::OK);
        assert!(denied.get("signature_hex").is_none());
        assert_eq!(usage(&app, &key).await, 3);
        let (status,verified) = call(&app,API_KEY_PLAIN,"/api/verify",serde_json::json!({"key_id":key,"key_version":signed["key_version"],"signature_hex":signed["signature_hex"],"payload_hex":payload()["payload_hex"]})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(verified["valid"], true);
        assert_eq!(usage(&app, &key).await, 3);
    }

    #[tokio::test]
    async fn assertions_and_raw_signatures_consume_the_same_policy_budget() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (_directory, app, key, signer) =
            fixture(vec![limited_policy(1)], "test-mldsa-budget").await;
        let (status,assertion) = call(&app,&signer,"/api/assertions/issue",serde_json::json!({"signing_key_id":key,"public_claims":{"invoice":"317"},"ttl_secs":300})).await;
        assert_eq!(status, StatusCode::OK, "{assertion}");
        assert_eq!(usage(&app, &key).await, 1);
        let (status, value) =
            call(&app, &signer, &format!("/api/keys/{key}/sign"), payload()).await;
        assert_ne!(status, StatusCode::OK);
        assert!(value.get("signature_hex").is_none());
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            "/api/assertions/verify",
            serde_json::json!({"signing_key_id":key,"assertion":assertion}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(usage(&app, &key).await, 1);
    }
    #[tokio::test]
    async fn expired_and_rotation_due_policies_withhold_signatures() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        for expired in [false, true] {
            let mut policy = limited_policy(3);
            if expired {
                policy.enforce_cryptoperiod = true;
                policy.max_lifetime = Some(std::time::Duration::ZERO);
            } else {
                policy.rotation_triggers =
                    vec![citadel_keystore::policy::RotationTrigger::UsageCount(0)];
            }
            let (_directory, app, key, signer) = fixture(vec![policy], "test-mldsa-budget").await;
            let (status, value) =
                call(&app, &signer, &format!("/api/keys/{key}/sign"), payload()).await;
            assert_ne!(status, StatusCode::OK, "{value}");
            assert!(value.get("signature_hex").is_none());
            assert_eq!(usage(&app, &key).await, 0);
        }
    }

    #[tokio::test]
    async fn failed_required_audit_retains_a_conservative_signature_charge() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let policy = limited_policy(2);
        let (directory, app, key, signer) =
            fixture(vec![policy.clone()], "test-mldsa-budget").await;
        let audit = directory.path().join("citadel-audit.jsonl");
        let saved = directory.path().join("retained-audit.jsonl");
        std::fs::rename(&audit, &saved).unwrap();
        std::fs::create_dir(&audit).unwrap();
        let endpoint = format!("/api/keys/{key}/sign");
        let (status, value) = call(&app, &signer, &endpoint, payload()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
        assert!(value.get("signature_hex").is_none());
        #[cfg(target_os = "linux")]
        {
            // A missing log is caught before the signer runs. No operation to charge.
            let meta_path = directory.path().join("keys").join(format!("{key}.json"));
            let early: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
            assert_eq!(early["usage_count"], 0);
            std::fs::remove_dir(&audit).unwrap();
            std::fs::rename(&saved, &audit).unwrap();
            let trigger = audit.with_extension("fail-signing-append");
            std::fs::write(&trigger, []).unwrap();
            let (status, value) = call(&app, &signer, &endpoint, payload()).await;
            std::fs::remove_file(trigger).unwrap();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{value}");
            assert!(value.get("signature_hex").is_none());
        }
        let metadata: serde_json::Value = serde_json::from_slice(
            &std::fs::read(directory.path().join("keys").join(format!("{key}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(metadata["usage_count"], 1);
        std::fs::remove_dir(&audit).unwrap();
        std::fs::rename(&saved, &audit).unwrap();
        drop(app);
        let app = test_app_in_with_policies(directory.path(), 10000, 1000.0, vec![]).await;
        let (status, value) = call(&app, &signer, &endpoint, payload()).await;
        assert_ne!(status, StatusCode::OK);
        assert!(value.get("signature_hex").is_none());
        assert_eq!(usage(&app, &key).await, 1);
        drop(app);
        let app = test_app_in_with_policies(directory.path(), 10000, 1000.0, vec![policy]).await;
        assert_eq!(usage(&app, &key).await, 1);
        let (status, _) = call(&app, &signer, &endpoint, payload()).await;
        assert_eq!(status, StatusCode::OK);
        let (status, value) = call(&app, &signer, &endpoint, payload()).await;
        assert_ne!(status, StatusCode::OK);
        assert!(value.get("signature_hex").is_none());
        assert_eq!(usage(&app, &key).await, 2);
    }
    #[tokio::test]
    async fn actual_process_restart_retains_policy_charge() {
        if let Ok(phase) = std::env::var("CITADEL_MLDSA_POLICY_TEST_PHASE") {
            let root = std::path::PathBuf::from(
                std::env::var_os("CITADEL_MLDSA_POLICY_TEST_DIR").unwrap(),
            );
            let directory = root.join("store");
            let fixture = root.join("fixture.json");
            let policy = limited_policy(2);
            if phase == "prepare" {
                let (app, key, signer) =
                    fixture_in(&directory, vec![policy], "test-mldsa-budget").await;
                let (status, signed) =
                    call(&app, &signer, &format!("/api/keys/{key}/sign"), payload()).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(usage(&app, &key).await, 1);
                std::fs::write(
                    &fixture,
                    serde_json::to_vec(
                        &serde_json::json!({"key":key,"signer":signer,"signed":signed}),
                    )
                    .unwrap(),
                )
                .unwrap();
            } else {
                assert!(phase == "resume" || phase == "confirm");
                let saved: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&fixture).unwrap()).unwrap();
                let key = saved["key"].as_str().unwrap();
                let signer = saved["signer"].as_str().unwrap();
                let app = test_app_in_with_policies(&directory, 10000, 1000.0, vec![policy]).await;
                let endpoint = format!("/api/keys/{key}/sign");
                if phase == "resume" {
                    assert_eq!(usage(&app, key).await, 1);
                    let (status, _) = call(&app, signer, &endpoint, payload()).await;
                    assert_eq!(status, StatusCode::OK);
                }
                assert_eq!(usage(&app, key).await, 2);
                let (status, denied) = call(&app, signer, &endpoint, payload()).await;
                assert_ne!(status, StatusCode::OK);
                assert!(denied.get("signature_hex").is_none());
                assert_eq!(usage(&app, key).await, 2);
                let signed = &saved["signed"];
                let (status,value) = call(&app,API_KEY_PLAIN,"/api/verify",serde_json::json!({"key_id":key,"key_version":signed["key_version"],"signature_hex":signed["signature_hex"],"payload_hex":payload()["payload_hex"]})).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(value["valid"], true);
            }
            println!("POLICY_PROCESS_PHASE {phase}");
            return;
        }
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let directory = tempfile::tempdir().unwrap();
        for phase in ["prepare", "resume", "confirm"] {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","integration::mldsa_policy_contract::actual_process_restart_retains_policy_charge","--nocapture","--test-threads=1"])
                .env("CITADEL_MLDSA_POLICY_TEST_PHASE",phase)
                .env("CITADEL_MLDSA_POLICY_TEST_DIR",directory.path())
                .output().unwrap();
            assert!(
                result.status.success(),
                "phase {phase} failed: {} {}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            let output = String::from_utf8(result.stdout).unwrap();
            assert!(output.contains(&format!("POLICY_PROCESS_PHASE {phase}")));
            println!("{output}");
        }
    }
    include!("cna_version_tests.rs");
    include!("mldsa87_tests.rs");
    include!("mldsa_coherence_tests.rs");
}
