// Explicit Linux coordinator test with the independent customer packet builder.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires Python cryptography and isolated retention environment; run explicitly"]
async fn native_import_http_owner_reopen_cancel_and_customer_publication() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let _env = API_ENV_LOCK.lock().unwrap();
    let temporary = tempfile::tempdir().unwrap();
    let store = temporary.path().join("store");
    let journal = temporary.path().join("journal");
    let checkpoint = temporary.path().join("checkpoint");
    std::fs::create_dir(&journal).unwrap();
    std::fs::create_dir(&checkpoint).unwrap();
    struct Restore(Vec<(&'static str, Option<std::ffi::OsString>)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            for (key, value) in &self.0 {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
    let _restore = Restore(
        [
            "CITADEL_REVOCATION_DIR",
            "CITADEL_CHECKPOINT_DIR",
            "CITADEL_KEY_HANDLE_POLICY",
            "CITADEL_ENABLE_METADATA_RETIREMENT",
        ]
        .into_iter()
        .map(|key| (key, std::env::var_os(key)))
        .collect(),
    );
    std::env::set_var("CITADEL_REVOCATION_DIR", &journal);
    std::env::set_var("CITADEL_CHECKPOINT_DIR", &checkpoint);
    std::env::set_var("CITADEL_ENABLE_METADATA_RETIREMENT", "1");
    std::env::remove_var("CITADEL_KEY_HANDLE_POLICY");
    citadel_keystore::revocations::Revocations::configured()
        .unwrap()
        .unwrap()
        .initialize(&[])
        .unwrap();
    let mut app = test_app_in(&store, 10000, 1000.0).await;
    let mut parent: Option<String> = None;
    let mut domain = String::new();
    for kind in ["Root", "Domain", "KeyEncrypting"] {
        let response = app
            .clone()
            .oneshot(req_post(
                "/api/keys",
                serde_json::json!({"name":kind,"key_type":kind,"parent_id":parent}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let id = json(response).await["key_id"].as_str().unwrap().to_owned();
        let response = app
            .clone()
            .oneshot(req_post(
                &format!("/api/keys/{id}/activate"),
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        assert!(response.status().is_success());
        if kind == "Domain" {
            domain = id.clone();
        }
        parent = Some(id);
    }
    let parent = parent.unwrap();
    let response = app.clone().oneshot(req_post(&format!("/api/v2/kms/keys/{parent}/retention"),serde_json::json!({"action":"enroll","inventory_id":"import-test","declared_complete":true}))).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let ring = format!("tenants/{domain}/projects/p/locations/local/key-rings/r");
    for (path, id) in [
        ("tenants".to_owned(), domain.clone()),
        (format!("tenants/{domain}/projects"), "p".into()),
        (
            format!("tenants/{domain}/projects/p/locations"),
            "local".into(),
        ),
        (
            format!("tenants/{domain}/projects/p/locations/local/key-rings"),
            "r".into(),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(req_post(
                &format!("/api/v2/kms/{path}"),
                serde_json::json!({"id":id}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }
    let second = json(
        app.clone()
            .oneshot(req_post(
                "/api/auth/keys",
                serde_json::json!({"name":"other","scopes":["admin"]}),
            ))
            .await
            .unwrap(),
    )
    .await;
    let other_id = second["key_id"].as_str().unwrap();
    let other_token = second["api_key"].as_str().unwrap();
    let policy = temporary.path().join("location.json");
    std::fs::write(
        &policy,
        serde_json::to_vec(&serde_json::json!({"deployment_location":"local","grants":[
            {"principal":"ck_bootstrap","ring":ring,"parent_key":parent},
            {"principal":other_id,"ring":ring,"parent_key":parent}
        ]}))
        .unwrap(),
    )
    .unwrap();
    drop(app);
    std::env::set_var("CITADEL_KEY_HANDLE_POLICY", &policy);
    app = test_app_in(&store, 10000, 1000.0).await;
    let path = format!("/api/v2/kms/{ring}/native-import-jobs/customer-1");
    let intent = serde_json::json!({"name":"imported-invoice","expires_unix":jiff::Timestamp::now().as_second()+3600});
    let response = app
        .clone()
        .oneshot(req_post(&path, intent.clone()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let prepared = json(response).await;
    assert_eq!(prepared["descriptor"]["issuer_id"], "ck_bootstrap");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&path)
                .header("authorization", auth(other_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    drop(app);
    app = test_app_in(&store, 10000, 1000.0).await;
    let response = json(app.clone().oneshot(req_get(&path)).await.unwrap()).await;
    assert_eq!(response["descriptor_utf8"], prepared["descriptor_utf8"]);
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../scripts/security/native_aes_import_customer_packet.py");
    let mut child =
        Command::new(std::env::var("CITADEL_TEST_PYTHON").unwrap_or_else(|_| "python3".into()))
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(prepared["descriptor_utf8"].as_str().unwrap().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let packet: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let submit = format!("{path}/submit");
    let response = app
        .clone()
        .oneshot(req_post(&submit, serde_json::json!({"packet":packet})))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let completed = json(response).await;
    assert_eq!(completed["phase"], "completed");
    assert!(completed["result"]["key_id"].is_string());
    drop(app);
    app = test_app_in(&store, 10000, 1000.0).await;
    let retry = json(
        app.clone()
            .oneshot(req_post(&submit, serde_json::json!({"packet":packet})))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(retry["result"], completed["result"]);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(&path)
                .header("authorization", auth(API_KEY_PLAIN))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let cancelled_path = format!("/api/v2/kms/{ring}/native-import-jobs/cancel-1");
    assert_eq!(
        app.clone()
            .oneshot(req_post(&cancelled_path, intent))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(&cancelled_path)
                    .header("authorization", auth(API_KEY_PLAIN))
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    drop(app);
    app = test_app_in(&store, 10000, 1000.0).await;
    assert_eq!(
        json(app.clone().oneshot(req_get(&cancelled_path)).await.unwrap()).await["phase"],
        "cancelled"
    );
    assert_eq!(
        app.clone()
            .oneshot(req_post(
                &format!("{cancelled_path}/submit"),
                serde_json::json!({"packet":packet})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
}
