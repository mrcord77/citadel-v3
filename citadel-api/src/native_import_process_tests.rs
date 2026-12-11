// Compiled ONLY into the test binary. No listener, production switch or abort path.
// Python owns disposable files, barriers and child termination; the real router,
// file catalog, custody and audit implementations execute each request.
pub(super) fn native_import_process_barrier(phase: &str) {
    let Some(root) = std::env::var_os("CITADEL_NATIVE_IMPORT_REHEARSAL") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    assert_eq!(
        std::fs::read(root.join("disposable-marker")).unwrap(),
        b"G12 synthetic only\n"
    );
    if std::fs::read_to_string(root.join("hold-phase"))
        .ok()
        .as_deref()
        != Some(phase)
    {
        return;
    }
    std::fs::write(root.join("barrier-reached"), phase).unwrap();
    // Bounded even if the supervising process disappears. Killing is exclusively
    // a supervisor action, never a production or library abort capability.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while root.join("hold-phase").exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "rehearsal barrier timed out"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "child worker for scripts/security/native_import_process_rehearsal.py only"]
async fn native_import_process_worker() {
    use std::io::BufRead;
    let root = std::path::PathBuf::from(
        std::env::var_os("CITADEL_NATIVE_IMPORT_REHEARSAL")
            .expect("disposable supervisor required"),
    );
    assert_eq!(
        std::fs::read(root.join("disposable-marker")).unwrap(),
        b"G12 synthetic only\n"
    );
    std::env::set_var("CITADEL_REVOCATION_DIR", root.join("journal"));
    std::env::set_var("CITADEL_CHECKPOINT_DIR", root.join("checkpoint"));
    std::env::set_var("CITADEL_ENABLE_METADATA_RETIREMENT", "1");
    if root.join("location.json").exists() {
        std::env::set_var("CITADEL_KEY_HANDLE_POLICY", root.join("location.json"));
    }
    if !root.join("authority-initialized").exists() {
        citadel_keystore::revocations::Revocations::configured()
            .unwrap()
            .unwrap()
            .initialize(&[])
            .unwrap();
        std::fs::write(root.join("authority-initialized"), b"initialized").unwrap();
    }
    let store = std::fs::read_to_string(root.join("store-path")).unwrap();
    if let Some(action) = std::env::var_os("CITADEL_NATIVE_ARCHIVE_ACTION") {
        assert!(action == "create-native" || action == "restore-native");
        let cli = std::env::var_os("CITADEL_NATIVE_IMPORT_TEST_CLI").unwrap();
        let result = std::process::Command::new(cli)
            .env("CITADEL_ENV", "production").env("CITADEL_MASTER_KEY", MASTER_KEY)
            .env("CITADEL_DATA_DIR", &store)
            .arg("backup").arg(action).arg(root.join("import.ctdlbak")).output().unwrap();
        assert!(result.status.success(), "offline backup failed: {}", String::from_utf8_lossy(&result.stderr));
        return;
    }
    let app = test_app_in(std::path::Path::new(&store), 10000, 1000.0).await;
    std::fs::write(root.join("worker-ready"), std::process::id().to_string()).unwrap();
    for (sequence, line) in std::io::stdin().lock().lines().enumerate() {
        let requests: Vec<serde_json::Value> = serde_json::from_str(&line.unwrap()).unwrap();
        assert!(!requests.is_empty() && requests.len() <= 8);
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(requests.len()));
        let mut tasks = tokio::task::JoinSet::new();
        for (index, value) in requests.into_iter().enumerate() {
            let app = app.clone();
            let start = start.clone();
            tasks.spawn(async move {
                let method = value["method"].as_str().unwrap();
                let path = value["path"].as_str().unwrap();
                assert!(path.starts_with("/api/"));
                let mut request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", auth(API_KEY_PLAIN));
                let body = if let Some(body) = value.get("body") {
                    request = request.header("content-type", "application/json");
                    Body::from(serde_json::to_vec(body).unwrap())
                } else {
                    Body::empty()
                };
                start.wait().await;
                let response = app.oneshot(request.body(body).unwrap()).await.unwrap();
                let status = response.status().as_u16();
                let bytes = response.into_body().collect().await.unwrap().to_bytes();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(
                    |_| serde_json::json!({"non_json":String::from_utf8_lossy(&bytes)}),
                );
                serde_json::json!({"index":index,"status":status,"body":body})
            });
        }
        let mut responses = Vec::new();
        while let Some(response) = tasks.join_next().await {
            responses.push(response.unwrap());
        }
        responses.sort_by_key(|r| r["index"].as_u64().unwrap());
        let pending = root.join("response-pending");
        std::fs::write(&pending, serde_json::to_vec(&responses).unwrap()).unwrap();
        std::fs::rename(pending, root.join(format!("response-{sequence}.json"))).unwrap();
    }
}
