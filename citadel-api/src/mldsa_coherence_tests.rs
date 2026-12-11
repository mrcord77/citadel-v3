mod mldsa_coherence_conformance {
    use super::*;
    #[tokio::test]
    async fn native_signing_withholds_inconsistent_public_metadata_without_charging() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut policy = limited_policy(10);
        policy.applies_to = vec![KeyType::Signing, KeyType::MlDsa87];
        let directory = tempfile::tempdir().unwrap();
        let mut app =
            test_app_in_with_policies(directory.path(), 10000, 1000.0, vec![policy.clone()]).await;
        let top = generate(&app, "Root", None, None).await;
        let domain = generate(&app, "Domain", Some(&top), None).await;
        let parent = generate(&app, "KeyEncrypting", Some(&domain), None).await;
        let (status,identity)=call(&app,API_KEY_PLAIN,"/api/auth/keys",serde_json::json!({"name":"coherence signer","scopes":["sign"],"allowed_domains":[domain]})).await;
        assert_eq!(status, StatusCode::CREATED);
        let signer = identity["api_key"].as_str().unwrap();
        for (kind, algorithm) in [
            ("Signing", citadel_signer::dsa::Algorithm::MlDsa65),
            ("MlDsa87", citadel_signer::dsa::Algorithm::MlDsa87),
        ] {
            let key = generate(&app, kind, Some(&parent), Some("test-mldsa-budget")).await;
            let endpoint = format!("/api/keys/{key}/sign");
            for version in [1, 2] {
                if version == 2 {
                    let (status, value) = call(
                        &app,
                        API_KEY_PLAIN,
                        &format!("/api/keys/{key}/rotate"),
                        serde_json::json!({}),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK, "{value}");
                }
                let path = directory.path().join("keys").join(format!("{key}.json"));
                let original = std::fs::read(&path).unwrap();
                let mut altered: serde_json::Value = serde_json::from_slice(&original).unwrap();
                let wrong = algorithm.verifying_key_from_seed(&[0x5b; 32]).unwrap();
                altered["versions"][version - 1]["public_key_hex"] = hex::encode(wrong).into();
                std::fs::write(&path, serde_json::to_vec(&altered).unwrap()).unwrap();
                drop(app);
                app = test_app_in_with_policies(
                    directory.path(),
                    10000,
                    1000.0,
                    vec![policy.clone()],
                )
                .await;
                let before = usage(&app, &key).await;
                let (status, denied) = call(&app, signer, &endpoint, payload()).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{denied}");
                assert!(denied["error"]
                    .as_str()
                    .unwrap()
                    .contains("metadata inconsistent"));
                assert!(denied.get("signature_hex").is_none());
                assert_eq!(usage(&app, &key).await, before);
                if kind == "Signing" {
                    let (status,denied)=call(&app,signer,"/api/assertions/issue",serde_json::json!({"signing_key_id":key,"public_claims":{"invoice":"317"},"ttl_secs":300})).await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
                    assert!(denied.get("signature_hex").is_none());
                    assert_eq!(usage(&app, &key).await, before);
                }
                std::fs::write(&path, original).unwrap();
                let (status, signed) = call(&app, signer, &endpoint, payload()).await;
                assert_eq!(status, StatusCode::OK, "{signed}");
                assert_eq!(signed["key_version"], version);
                assert_eq!(usage(&app, &key).await, before + 1);
                let (status,verified)=call(&app,API_KEY_PLAIN,"/api/verify",serde_json::json!({"key_id":key,"key_version":version,"signature_hex":signed["signature_hex"],"payload_hex":payload()["payload_hex"]})).await;
                assert_eq!(status, StatusCode::OK, "{verified}");
                assert_eq!(verified["valid"], true);
            }
        }
    }
}
