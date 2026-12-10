// SPDX-License-Identifier: AGPL-3.0-or-later
// Included in integration_tests to exercise the real router and fixture helpers.
mod granular_scopes {
    use super::*;

    #[tokio::test]
    async fn primary_http_revision_roles_and_domain_isolation() {
        let app = test_app().await;
        let (_, domain, _, dek, other_domain, _, _) = build_two_domain_hierarchy(&app).await;
        let path = format!("/api/v2/kms/keys/{dek}/primary");
        let read = app.clone().oneshot(req_get(&path)).await.unwrap();
        assert_eq!(read.status(), StatusCode::OK);
        assert_eq!(json(read).await, serde_json::json!({"key_id":dek,"version":1,"primary_revision":0}));
        let rotated = app.clone().oneshot(req_post(&format!("/api/keys/{dek}/rotate"), serde_json::json!({}))).await.unwrap();
        assert_eq!(rotated.status(), StatusCode::OK);
        for scope in ["read", "encrypt", "data-encrypt", "data-decrypt", "sign"] {
            let token = credential(&app, &domain, scope).await;
            assert_eq!(call(&app, &token, &path, serde_json::json!({"version":1,"expected_revision":1})).await.status(), StatusCode::FORBIDDEN);
        }
        let other = credential(&app, &other_domain, "manage").await;
        assert_eq!(call(&app, &other, &path, serde_json::json!({"version":1,"expected_revision":1})).await.status(), StatusCode::NOT_FOUND);
        let manager = credential(&app, &domain, "manage").await;
        for body in [serde_json::json!({"version":1}), serde_json::json!({"version":1,"expected_revision":1,"extra":true}), serde_json::json!({"version":-1,"expected_revision":1})] {
            assert_eq!(call(&app, &manager, &path, body).await.status(), StatusCode::BAD_REQUEST);
        }
        let selected = call(&app, &manager, &path, serde_json::json!({"version":1,"expected_revision":1})).await;
        assert_eq!(selected.status(), StatusCode::OK);
        assert_eq!(json(selected).await, serde_json::json!({"key_id":dek,"version":1,"primary_revision":2}));
        for (version, revision, status) in [(1,1,StatusCode::CONFLICT), (1,2,StatusCode::OK), (0,2,StatusCode::CONFLICT), (99,2,StatusCode::CONFLICT)] {
            assert_eq!(call(&app, &manager, &path, serde_json::json!({"version":version,"expected_revision":revision})).await.status(), status);
        }
        let key = app.clone().oneshot(req_get(&format!("/api/keys/{dek}"))).await.unwrap();
        assert_eq!(json(key).await["version"], 1);
        let encrypted = app.clone().oneshot(req_post(&format!("/api/keys/{dek}/encrypt"),
            serde_json::json!({"plaintext":"primary canary","aad":"primary","context":"primary"}))).await.unwrap();
        assert_eq!(encrypted.status(), StatusCode::OK);
        let blob = json(encrypted).await;
        assert_eq!(blob["key_version"], 1);
        let decrypted = app.clone().oneshot(req_post("/api/decrypt", serde_json::json!({"blob":blob,"aad":"primary","context":"primary"}))).await.unwrap();
        assert_eq!(decrypted.status(), StatusCode::OK);
        assert_eq!(json(decrypted).await["plaintext"], "primary canary");
        let revoked = app.clone().oneshot(req_post(&format!("/api/keys/{dek}/revoke"), serde_json::json!({"reason":"fixture"}))).await.unwrap();
        assert_eq!(revoked.status(), StatusCode::OK);
        assert_eq!(call(&app, &manager, &path, serde_json::json!({"version":2,"expected_revision":2})).await.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn permission_matrix_and_serialization() {
        let scopes = [Scope::Read, Scope::Encrypt, Scope::DataEncrypt, Scope::DataDecrypt,
            Scope::Sign, Scope::RecordRead, Scope::RecordWrite, Scope::Manage, Scope::Admin];
        for granted in &scopes {
            let encoded = serde_json::to_string(granted).unwrap();
            assert_eq!(serde_json::from_str::<Scope>(&encoded).unwrap(), *granted);
            assert_eq!(Scope::from_str(granted.as_str()), Some(granted.clone()));
            for required in &scopes {
                let expected = granted == &Scope::Admin || granted == required
                    || (granted == &Scope::Encrypt && matches!(required,
                        Scope::DataEncrypt | Scope::DataDecrypt | Scope::Sign));
                assert_eq!(has_scope(&[granted.clone()], required), expected);
                assert!(!has_scope(&[], required));
            }
        }
        for (path, scope) in [
            ("/api/keys/key/encrypt", Scope::DataEncrypt),
            ("/api/decrypt", Scope::DataDecrypt),
            ("/api/keys/key/sign", Scope::Sign),
            ("/api/assertions/issue", Scope::Sign),
            ("/api/v1/keys/key/encrypt", Scope::RecordWrite),
            ("/api/v2/keys/key/encrypt", Scope::RecordWrite),
            ("/api/v1/records/record/decrypt", Scope::RecordRead),
            ("/api/v2/records/record/migrate/prepare", Scope::RecordRead),
        ] {
            assert_eq!(required_scope(path, "POST"), Some(scope));
        }
    }

    async fn credential(app: &Router, domain: &str, scope: &str) -> String {
        let response = app.clone().oneshot(req_post("/api/auth/keys",
            serde_json::json!({"name":scope,"scopes":[scope],"allowed_domains":[domain]})))
            .await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        json(response).await["api_key"].as_str().unwrap().to_owned()
    }

    async fn call(app: &Router, token: &str, path: &str, body: serde_json::Value) -> Response {
        app.clone().oneshot(Request::builder().method("POST").uri(path)
            .header("authorization", format!("Bearer {}", token))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string())).unwrap()).await.unwrap()
    }

    #[tokio::test]
    async fn native_roles_roundtrip_and_denials() {
        let app = test_app().await;
        let (_, domain, kek, dek, other_domain, _, _) = build_two_domain_hierarchy(&app).await;
        let response = app.clone().oneshot(req_post("/api/keys", serde_json::json!({
            "name":"scope-signing", "key_type":"signing", "parent_id":kek
        }))).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let signing = json(response).await["key_id"].as_str().unwrap().to_owned();
        let response = app.clone().oneshot(req_post(&format!("/api/keys/{signing}/activate"),
            serde_json::json!({}))).await.unwrap();
        assert!(response.status().is_success());
        let encrypt_path = format!("/api/keys/{dek}/encrypt");
        let sign_path = format!("/api/keys/{signing}/sign");
        let encrypt_body = serde_json::json!({"plaintext":"scope canary", "aad":"scope", "context":"scope"});
        let sign_body = serde_json::json!({"payload_hex":hex::encode(b"scope canary")});
        let encryptor = credential(&app, &domain, "data-encrypt").await;
        let response = call(&app, &encryptor, &encrypt_path, encrypt_body.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let blob = json(response).await;
        let decrypt_body = serde_json::json!({"blob":blob,"aad":"scope","context":"scope"});
        for scope in ["data-encrypt", "data-decrypt", "sign", "manage", "read", "encrypt"] {
            let token = credential(&app, &domain, scope).await;
            for (path, body, allowed) in [
                (encrypt_path.as_str(), encrypt_body.clone(), scope == "data-encrypt" || scope == "encrypt"),
                ("/api/decrypt", decrypt_body.clone(), scope == "data-decrypt" || scope == "encrypt"),
                (sign_path.as_str(), sign_body.clone(), scope == "sign" || scope == "encrypt"),
            ] {
                // Native ciphertexts are one-use: each positive decrypt needs a fresh envelope.
                let body = if path == "/api/decrypt" {
                    let fresh = call(&app, &encryptor, &encrypt_path, encrypt_body.clone()).await;
                    assert_eq!(fresh.status(), StatusCode::OK);
                    serde_json::json!({"blob":json(fresh).await,"aad":"scope","context":"scope"})
                } else { body };
                let response = call(&app, &token, path, body).await;
                assert_eq!(response.status(), if allowed {StatusCode::OK} else {StatusCode::FORBIDDEN},
                    "scope={scope} path={path}");
                if allowed && path == "/api/decrypt" {
                    assert_eq!(json(response).await["plaintext"], "scope canary");
                } else if allowed && path == sign_path {
                    let signed = json(response).await;
                    let verification = app.clone().oneshot(req_post("/api/verify", serde_json::json!({
                        "key_id":signing, "payload_hex":sign_body["payload_hex"],
                        "signature_hex":signed["signature_hex"], "key_version":signed["key_version"]
                    }))).await.unwrap();
                    assert_eq!(verification.status(), StatusCode::OK);
                    assert_eq!(json(verification).await["valid"], true);
                }
            }
        }
        // Matching operation permission never bypasses the domain boundary.
        for (scope, path, body, expected) in [
            ("data-encrypt", encrypt_path.as_str(), encrypt_body, StatusCode::FORBIDDEN),
            ("data-decrypt", "/api/decrypt", decrypt_body, StatusCode::BAD_REQUEST),
            ("sign", sign_path.as_str(), sign_body, StatusCode::FORBIDDEN),
        ] {
            let token = credential(&app, &other_domain, scope).await;
            assert_eq!(call(&app, &token, path, body).await.status(), expected);
        }
    }
}
