// SPDX-License-Identifier: AGPL-3.0-or-later
// Included in integration_tests to exercise the real router and fixture helpers.
mod granular_scopes {
    use super::*;

    #[test]
    fn mac_permissions_apply_only_to_key_operations() {
        for (name, scope) in [("mac-sign", Scope::MacSign), ("mac-verify", Scope::MacVerify)] {
            let key_operation = format!("/api/v2/kms/keys/example/{name}");
            assert_eq!(required_scope(&key_operation, "POST"), Some(scope));
            assert_eq!(required_scope(&key_operation, "GET"), Some(Scope::Read));
            let ring = format!("/api/v2/kms/tenants/t/projects/p/locations/l/key-rings/{name}");
            assert_eq!(required_scope(&ring, "GET"), Some(Scope::Read));
            assert_eq!(required_scope(&ring, "PATCH"), Some(Scope::Manage));
            let credential = format!("/api/auth/keys/{name}");
            assert_eq!(required_scope(&credential, "DELETE"), Some(Scope::Admin));
        }
    }

    #[tokio::test]
    async fn conditional_rotation_http_contract_and_isolation() {
        let app = test_app().await;
        let (_, domain, _, dek, other_domain, _, _) = build_two_domain_hierarchy(&app).await;
        let path = format!("/api/v2/kms/keys/{dek}/rotate");
        assert_eq!(required_scope(&path, "POST"), Some(Scope::Manage));
        for scope in ["read", "encrypt", "data-encrypt", "data-decrypt", "sign"] {
            let token = credential(&app, &domain, scope).await;
            assert_eq!(call(&app, &token, &path, serde_json::json!({"expected_revision":0})).await.status(), StatusCode::FORBIDDEN);
        }
        let other = credential(&app, &other_domain, "manage").await;
        assert_eq!(call(&app, &other, &path, serde_json::json!({"expected_revision":0})).await.status(), StatusCode::NOT_FOUND);
        let manager = credential(&app, &domain, "manage").await;
        for body in [serde_json::json!({}), serde_json::json!({"expected_revision":-1}),
            serde_json::json!({"expected_revision":0,"extra":true})] {
            assert_eq!(call(&app, &manager, &path, body).await.status(), StatusCode::BAD_REQUEST);
        }
        let rotated = call(&app, &manager, &path, serde_json::json!({"expected_revision":0})).await;
        assert_eq!(rotated.status(), StatusCode::OK);
        assert_eq!(json(rotated).await, serde_json::json!({"key_id":dek,"version":2,"primary_revision":1}));
        assert_eq!(call(&app, &manager, &path, serde_json::json!({"expected_revision":0})).await.status(), StatusCode::CONFLICT);
        let versions = app.clone().oneshot(req_get(&format!("/api/v2/kms/keys/{dek}/versions"))).await.unwrap();
        assert_eq!(json(versions).await["versions"].as_array().unwrap().len(), 2);
        let revoked = app.clone().oneshot(req_post(&format!("/api/keys/{dek}/revoke"), serde_json::json!({"reason":"fixture"}))).await.unwrap();
        assert_eq!(revoked.status(), StatusCode::OK);
        assert_eq!(call(&app, &manager, &path, serde_json::json!({"expected_revision":1})).await.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn version_state_assertions_deny_and_recover() {
        let app = test_app().await;
        let (_, _, kek, _, _, _, _) = build_two_domain_hierarchy(&app).await;
        let created = app.clone().oneshot(req_post("/api/keys", serde_json::json!({
            "name":"version-signing", "key_type":"signing", "parent_id":kek
        }))).await.unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let id = json(created).await["key_id"].as_str().unwrap().to_owned();
        assert_eq!(app.clone().oneshot(req_post(&format!("/api/keys/{id}/activate"), serde_json::json!({}))).await.unwrap().status(), StatusCode::OK);
        let issue = serde_json::json!({"signing_key_id":id,"public_claims":{"sub":"canary"},"ttl_secs":3600});
        let issued = app.clone().oneshot(req_post("/api/assertions/issue", issue.clone())).await.unwrap();
        assert_eq!(issued.status(), StatusCode::OK);
        let verify = serde_json::json!({"signing_key_id":id,"assertion":json(issued).await});
        assert_eq!(app.clone().oneshot(req_post("/api/assertions/verify", verify.clone())).await.unwrap().status(), StatusCode::OK);
        let path = format!("/api/v2/kms/keys/{id}/versions/1/state");
        assert_eq!(app.clone().oneshot(req_post(&path, serde_json::json!({"disabled":true,"expected_revision":0}))).await.unwrap().status(), StatusCode::OK);
        assert!(!app.clone().oneshot(req_post("/api/assertions/issue", issue.clone())).await.unwrap().status().is_success());
        assert_eq!(app.clone().oneshot(req_post("/api/assertions/verify", verify.clone())).await.unwrap().status(), StatusCode::FORBIDDEN);
        assert_eq!(app.clone().oneshot(req_post(&path, serde_json::json!({"disabled":false,"expected_revision":1}))).await.unwrap().status(), StatusCode::OK);
        assert_eq!(app.clone().oneshot(req_post("/api/assertions/verify", verify)).await.unwrap().status(), StatusCode::OK);
        assert_eq!(app.clone().oneshot(req_post("/api/assertions/issue", issue)).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn version_state_http_roles_recovery_and_revocation() {
        let app = test_app().await;
        let (_, domain, _, dek, other_domain, _, _) = build_two_domain_hierarchy(&app).await;
        let path = format!("/api/v2/kms/keys/{dek}/versions/1/state");
        let primary = format!("/api/v2/kms/keys/{dek}/primary");
        let encrypt = format!("/api/keys/{dek}/encrypt");
        let payload = serde_json::json!({"plaintext":"version exact canary","aad":"state","context":"state"});
        let encrypted = app.clone().oneshot(req_post(&encrypt, payload.clone())).await.unwrap();
        assert_eq!(encrypted.status(), StatusCode::OK);
        let blob = json(encrypted).await;
        let decrypt = serde_json::json!({"blob":blob,"aad":"state","context":"state"});
        for scope in ["read", "encrypt", "data-encrypt", "data-decrypt", "sign"] {
            let token = credential(&app, &domain, scope).await;
            assert_eq!(call(&app, &token, &path, serde_json::json!({"disabled":true,"expected_revision":0})).await.status(), StatusCode::FORBIDDEN);
        }
        let other = credential(&app, &other_domain, "manage").await;
        assert_eq!(call(&app, &other, &path, serde_json::json!({"disabled":true,"expected_revision":0})).await.status(), StatusCode::NOT_FOUND);
        let manager = credential(&app, &domain, "manage").await;
        for body in [serde_json::json!({"disabled":true}), serde_json::json!({"disabled":true,"expected_revision":0,"extra":true}), serde_json::json!({"disabled":"true","expected_revision":0})] {
            assert_eq!(call(&app, &manager, &path, body).await.status(), StatusCode::BAD_REQUEST);
        }
        let response = call(&app, &manager, &path, serde_json::json!({"disabled":true,"expected_revision":0})).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json(response).await, serde_json::json!({"key_id":dek,"version":1,"disabled":true,"primary_revision":1}));
        let version = app.clone().oneshot(req_get(&format!("/api/v2/kms/keys/{dek}/versions/1"))).await.unwrap();
        assert_eq!(json(version).await["disabled"], true);
        let versions = app.clone().oneshot(req_get(&format!("/api/v2/kms/keys/{dek}/versions"))).await.unwrap();
        assert_eq!(json(versions).await["versions"][0]["disabled"], true);
        assert!(!app.clone().oneshot(req_post(&encrypt, payload.clone())).await.unwrap().status().is_success());
        assert!(!app.clone().oneshot(req_post("/api/decrypt", decrypt.clone())).await.unwrap().status().is_success());
        assert_eq!(call(&app, &manager, &primary, serde_json::json!({"version":1,"expected_revision":1})).await.status(), StatusCode::CONFLICT);
        assert_eq!(call(&app, &manager, &path, serde_json::json!({"disabled":false,"expected_revision":0})).await.status(), StatusCode::CONFLICT);
        assert_eq!(call(&app, &manager, &path, serde_json::json!({"disabled":false,"expected_revision":1})).await.status(), StatusCode::OK);
        let recovered = app.clone().oneshot(req_post("/api/decrypt", decrypt)).await.unwrap();
        assert_eq!(recovered.status(), StatusCode::OK);
        assert_eq!(json(recovered).await["plaintext"], "version exact canary");
        assert_eq!(app.clone().oneshot(req_post(&encrypt, payload)).await.unwrap().status(), StatusCode::OK);
        assert_eq!(call(&app, &manager, &path, serde_json::json!({"disabled":true,"expected_revision":2})).await.status(), StatusCode::OK);
        let revoked = app.clone().oneshot(req_post(&format!("/api/keys/{dek}/revoke"), serde_json::json!({"reason":"fixture"}))).await.unwrap();
        assert_eq!(revoked.status(), StatusCode::OK);
        assert_eq!(call(&app, &manager, &path, serde_json::json!({"disabled":false,"expected_revision":3})).await.status(), StatusCode::FORBIDDEN);
    }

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
                assert_eq!(has_scope(std::slice::from_ref(granted), required), expected);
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

#[cfg(test)]
mod creation_operation_status {
    use crate::{has_scope, required_scope, Scope};
    #[test]
    fn creation_status_requires_current_management_permission() {
        let scope = required_scope("/api/v2/kms/key-creation-operations/retry-1", "GET").unwrap();
        assert_eq!(scope, Scope::Manage);
        assert!(!has_scope(&[Scope::Read], &scope));
        assert!(!has_scope(&[Scope::KeyHandle], &scope));
        assert!(has_scope(&[Scope::Manage], &scope));
        assert!(!crate::credential_conditions::supports_path("/api/v2/kms/key-creation-operations/retry-1", "GET"));
    }
}

#[test]
fn signing_budget_inventory_requires_read_without_adding_sign_permission() {
    assert_eq!(crate::required_scope("/api/v2/kms/keys/0123456789abcdef0123456789abcdef/signing-budget","GET"),Some(crate::Scope::Read));
    assert!(!crate::has_scope(&[crate::Scope::Sign],&crate::Scope::Read));
}
