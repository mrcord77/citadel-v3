mod cna_conformance {
    use super::*;
    async fn issue(app: &Router, signer: &str, key: &str) -> (StatusCode, serde_json::Value) {
        call(app, signer, "/api/assertions/issue", serde_json::json!({"signing_key_id":key,"public_claims":{"invoice":"317","amount":"USD 24.19"},"ttl_secs":300})).await
    }
    async fn verify(
        app: &Router,
        key: &str,
        assertion: &serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        call(
            app,
            API_KEY_PLAIN,
            "/api/assertions/verify",
            serde_json::json!({"signing_key_id":key,"assertion":assertion}),
        )
        .await
    }
    #[tokio::test]
    async fn historical_assertion_remains_valid_until_its_version_is_disabled() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (directory, app, key, signer) =
            fixture(vec![limited_policy(10)], "test-mldsa-budget").await;
        let (status, old) = issue(&app, &signer, &key).await;
        assert_eq!(status, StatusCode::OK, "{old}");
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            &format!("/api/keys/{key}/rotate"),
            serde_json::json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (status, value) = verify(&app, &key, &old).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["public_claims"]["invoice"], "317");
        let (status, current) = issue(&app, &signer, &key).await;
        assert_eq!(status, StatusCode::OK, "{current}");
        assert_eq!(current["signing_key_version"], 2);
        drop(app);
        let app =
            test_app_in_with_policies(directory.path(), 10000, 1000.0, vec![limited_policy(10)])
                .await;
        assert_eq!(verify(&app, &key, &old).await.0, StatusCode::OK);
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            &format!("/api/v2/kms/keys/{key}/versions/1/state"),
            serde_json::json!({"disabled":true,"expected_revision":1}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(verify(&app, &key, &old).await.0, StatusCode::FORBIDDEN);
        assert_eq!(verify(&app, &key, &current).await.0, StatusCode::OK);
        let (status, value) = call(
            &app,
            API_KEY_PLAIN,
            &format!("/api/keys/{key}/revoke"),
            serde_json::json!({"reason":"invoice signing authority retired"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(verify(&app, &key, &current).await.0, StatusCode::FORBIDDEN);
        assert_eq!(usage(&app, &key).await, 2);
    }
    #[tokio::test]
    async fn rotation_and_assertion_issuance_produce_only_verifiable_declared_versions() {
        let _guard = API_ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let (_directory, app, key, signer) =
            fixture(vec![limited_policy(100)], "test-mldsa-budget").await;
        let mut jobs = Vec::new();
        for _ in 0..24 {
            let (app, key, signer) = (app.clone(), key.clone(), signer.clone());
            jobs.push(tokio::spawn(
                async move { issue(&app, &signer, &key).await },
            ));
        }
        let rotate_app = app.clone();
        let rotate_key = key.clone();
        let rotation = tokio::spawn(async move {
            call(
                &rotate_app,
                API_KEY_PLAIN,
                &format!("/api/keys/{rotate_key}/rotate"),
                serde_json::json!({}),
            )
            .await
        });
        let (status, value) = rotation.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{value}");
        let mut accepted = 0;
        for job in jobs {
            let (status, assertion) = job.await.unwrap();
            if status == StatusCode::OK {
                accepted += 1;
                let (status, value) = verify(&app, &key, &assertion).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "declared={} {value}",
                    assertion["signing_key_version"]
                );
                assert_eq!(value["public_claims"]["amount"], "USD 24.19");
            } else {
                assert_eq!(status, StatusCode::FORBIDDEN, "{assertion}");
                assert!(assertion.get("signature_hex").is_none());
            }
        }
        assert!(accepted > 0);
        assert_eq!(usage(&app, &key).await, accepted);
    }
}
