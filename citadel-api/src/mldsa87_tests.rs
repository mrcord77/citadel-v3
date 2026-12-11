mod mldsa87_conformance {
    use super::*;
    #[tokio::test]
    async fn authorized_pure_87_signing_preserves_policy_rotation_and_restart() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut policy = limited_policy(2);
        policy.applies_to = vec![KeyType::MlDsa87];
        let directory = tempfile::tempdir().unwrap();
        let app =
            test_app_in_with_policies(directory.path(), 10000, 1000.0, vec![policy.clone()]).await;
        let top = generate(&app, "Root", None, None).await;
        let domain = generate(&app, "Domain", Some(&top), None).await;
        let kek = generate(&app, "KeyEncrypting", Some(&domain), None).await;
        let key = generate(&app, "MlDsa87", Some(&kek), Some("test-mldsa-budget")).await;
        let (status, identity) = call(
            &app,
            API_KEY_PLAIN,
            "/api/auth/keys",
            serde_json::json!({"name":"87 signer","scopes":["sign"],"allowed_domains":[domain]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{identity}");
        let signer = identity["api_key"].as_str().unwrap();
        let endpoint = format!("/api/keys/{key}/sign");
        let (status, first) = call(&app, signer, &endpoint, payload()).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["signature_hex"].as_str().unwrap().len(), 9254);
        let (status,verified)=call(&app,API_KEY_PLAIN,"/api/verify",serde_json::json!({"key_id":key,"key_version":1,"signature_hex":first["signature_hex"],"payload_hex":payload()["payload_hex"]})).await;
        assert_eq!(status, StatusCode::OK, "{verified}");
        assert_eq!(verified["valid"], true);
        let (status, cna) = call(
            &app,
            signer,
            "/api/assertions/issue",
            serde_json::json!({"signing_key_id":key,"public_claims":{},"ttl_secs":300}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cna}");
        assert_eq!(usage(&app, &key).await, 1);
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            &format!("/api/keys/{key}/rotate"),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (status, second) = call(&app, signer, &endpoint, payload()).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(second["key_version"], 2);
        assert_eq!(usage(&app, &key).await, 2);
        drop(app);
        let app = test_app_in_with_policies(directory.path(), 10000, 1000.0, vec![policy]).await;
        let (status, denied) = call(&app, signer, &endpoint, payload()).await;
        assert_ne!(status, StatusCode::OK);
        assert!(denied.get("signature_hex").is_none());
        assert_eq!(usage(&app, &key).await, 2);
        let (status,verified)=call(&app,API_KEY_PLAIN,"/api/verify",serde_json::json!({"key_id":key,"key_version":1,"signature_hex":first["signature_hex"],"payload_hex":payload()["payload_hex"]})).await;
        assert_eq!(status, StatusCode::OK, "{verified}");
        assert_eq!(verified["valid"], true);
    }
}
