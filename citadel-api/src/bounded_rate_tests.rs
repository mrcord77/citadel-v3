// SPDX-License-Identifier: AGPL-3.0-or-later
mod credential_capacity {
    use super::*;

    struct PendingBody(Option<Arc<Semaphore>>);
    impl axum::body::HttpBody for PendingBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>)
            -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            if let Some(entered) = self.0.take() { entered.add_permits(1); }
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn credential_saturation_isolated_after_auth_and_cancel_recovers_capacity() {
        let app = test_app().await;
        let created = app.clone().oneshot(req_post("/api/auth/keys", serde_json::json!({
            "name":"capacity fixture", "scopes":["admin"], "allowed_domains":null
        }))).await.unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let created = json(created).await;
        let other = created["api_key"].as_str().unwrap();
        let entered = Arc::new(Semaphore::new(0));
        let mut pending = Vec::new();
        for _ in 0..MAX_ACTIVE_PER_CREDENTIAL {
            let mut request = req_get("/api/status");
            *request.body_mut() = Body::new(PendingBody(Some(entered.clone())));
            pending.push(tokio::spawn(app.clone().oneshot(request)));
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.acquire_many(MAX_ACTIVE_PER_CREDENTIAL as u32))
            .await.unwrap().unwrap().forget();
        let denied = app.clone().oneshot(req_post("/api/keys", serde_json::json!({"name":"must not exist", "key_type":"Root"}))).await.unwrap();
        assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(denied.headers()[header::RETRY_AFTER], "1");
        let denied = json(denied).await;
        assert_eq!(denied["error"], "active request capacity exhausted for this API key");
        assert!(denied["request_id"].as_str().is_some_and(|s| !s.is_empty()));
        let other_request = Request::builder().uri("/api/status").header("authorization", auth(other)).body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(other_request).await.unwrap().status(), StatusCode::OK);
        let unauthenticated = Request::builder().uri("/api/status").body(Body::empty()).unwrap();
        assert_eq!(app.clone().oneshot(unauthenticated).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        assert_eq!(app.clone().oneshot(req_get("/health")).await.unwrap().status(), StatusCode::OK);
        for task in pending { task.abort(); assert!(task.await.unwrap_err().is_cancelled()); }
        assert_eq!(app.clone().oneshot(req_get("/api/status")).await.unwrap().status(), StatusCode::OK);
        // Endpoint errors must also release the credential permit.
        for _ in 0..MAX_ACTIVE_PER_CREDENTIAL + 1 {
            assert_eq!(app.clone().oneshot(req_post("/api/keys", serde_json::json!({}))).await.unwrap().status(), StatusCode::UNPROCESSABLE_ENTITY);
        }
        let inventory = json(app.oneshot(req_get("/api/keys")).await.unwrap()).await;
        assert!(!inventory.to_string().contains("must not exist"));
    }

    #[tokio::test(start_paused = true)]
    async fn credential_permit_released_by_outer_deadline() {
        let limiter = Arc::new(CredentialAdmission::new(1, 1));
        let inner = limiter.clone();
        let app = Router::new().route("/pending", get(|| async { std::future::pending::<StatusCode>().await }))
            .layer(middleware::from_fn(move |req: Request<Body>, next: Next| {
                let limiter = inner.clone();
                async move {
                    let _permit = limiter.try_acquire("fixture").unwrap();
                    next.run(req).await
                }
            }))
            .layer(middleware::from_fn_with_state(Arc::new(Semaphore::new(1)), admission_middleware));
        assert_eq!(app.oneshot(Request::builder().uri("/pending").body(Body::empty()).unwrap()).await.unwrap().status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(limiter.try_acquire("fixture").is_some());
    }
}

mod inflight_admission {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fixture(slots: Arc<Semaphore>, entered: Arc<Semaphore>, release: Arc<Semaphore>, calls: Arc<AtomicUsize>) -> Router {
        Router::new()
            .route("/work", get(move || {
                let (entered, release, calls) = (entered.clone(), release.clone(), calls.clone());
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    entered.add_permits(1);
                    release.acquire().await.unwrap().forget();
                    StatusCode::OK
                }
            }))
            .route("/error", get(|| async { StatusCode::BAD_REQUEST }))
            .route("/health", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(slots, admission_middleware))
    }

    async fn call(app: Router, path: &str) -> Response {
        app.oneshot(Request::builder().uri(path).body(Body::empty()).unwrap()).await.unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_drops_pending_handler_releases_capacity_and_never_retries() {
        struct DropSignal(Arc<AtomicUsize>);
        impl Drop for DropSignal {
            fn drop(&mut self) { self.0.fetch_add(1, Ordering::SeqCst); }
        }
        let slots = Arc::new(Semaphore::new(1));
        let effects = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (handler_effects, handler_dropped) = (effects.clone(), dropped.clone());
        let app = Router::new()
            .route("/work", post(move || {
                let (effects, dropped) = (handler_effects.clone(), handler_dropped.clone());
                async move {
                    let _guard = DropSignal(dropped);
                    effects.fetch_add(1, Ordering::SeqCst);
                    std::future::pending::<()>().await;
                    StatusCode::OK
                }
            }))
            .route("/ready", get(|| async { StatusCode::NO_CONTENT }))
            .layer(middleware::from_fn_with_state(slots.clone(), admission_middleware));
        let start = tokio::time::Instant::now();
        let response = app.clone().oneshot(Request::builder().method("POST").uri("/work")
            .body(Body::empty()).unwrap()).await.unwrap();
        assert!(start.elapsed() >= REQUEST_DEADLINE);
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(!response.headers().contains_key(header::RETRY_AFTER));
        let body = json(response).await;
        assert_eq!(body["error"], "request deadline exceeded; operation outcome may be unknown");
        assert!(body["request_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(effects.load(Ordering::SeqCst), 1); // Already-started side effects survive.
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(call(app, "/ready").await.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_covers_pending_request_body_before_endpoint_execution() {
        struct PendingBody;
        impl axum::body::HttpBody for PendingBody {
            type Data = axum::body::Bytes;
            type Error = std::convert::Infallible;
            fn poll_frame(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>)
                -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                std::task::Poll::Pending
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = calls.clone();
        let slots = Arc::new(Semaphore::new(1));
        let app = Router::new()
            .route("/body", post(move |_: String| async move {
                handler_calls.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }))
            .layer(middleware::from_fn(request_body_middleware))
            .layer(middleware::from_fn_with_state(slots.clone(), admission_middleware));
        let response = app.oneshot(Request::builder().method("POST").uri("/body")
            .body(Body::new(PendingBody)).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_preserves_early_response_and_exempts_only_exact_health_path() {
        let slots = Arc::new(Semaphore::new(1));
        let app = Router::new()
            .route("/early", get(|| async {
                tokio::time::sleep(REQUEST_DEADLINE - std::time::Duration::from_secs(1)).await;
                (StatusCode::CONFLICT, "fixture conflict")
            }))
            .route("/health", get(|| async {
                tokio::time::sleep(REQUEST_DEADLINE + std::time::Duration::from_secs(1)).await;
                StatusCode::OK
            }))
            .route("/health/slow", get(|| async {
                std::future::pending::<()>().await;
                StatusCode::OK
            }))
            .layer(middleware::from_fn_with_state(slots.clone(), admission_middleware));
        let response = call(app.clone(), "/early").await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.into_body().collect().await.unwrap().to_bytes(), "fixture conflict");
        assert_eq!(call(app.clone(), "/health?probe=1").await.status(), StatusCode::OK);
        assert_eq!(call(app, "/health/slow").await.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn inflight_saturation_has_no_queue_and_releases_on_completion() {
        let slots = Arc::new(Semaphore::new(2));
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let app = fixture(slots.clone(), entered.clone(), release.clone(), calls.clone());
        let first = tokio::spawn(call(app.clone(), "/work"));
        let second = tokio::spawn(call(app.clone(), "/work"));
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.acquire_many(2)).await.unwrap().unwrap().forget();
        let denied = tokio::time::timeout(std::time::Duration::from_secs(5), call(app.clone(), "/work")).await.unwrap();
        assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(denied.headers()[header::RETRY_AFTER], "1");
        let body = json(denied).await;
        assert_eq!(body["error"], "request capacity exhausted");
        assert!(body["request_id"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(call(app.clone(), "/health").await.status(), StatusCode::OK);
        assert_eq!(slots.available_permits(), 0);
        release.add_permits(2);
        assert_eq!(first.await.unwrap().status(), StatusCode::OK);
        assert_eq!(second.await.unwrap().status(), StatusCode::OK);
        assert_eq!(slots.available_permits(), 2);
        release.add_permits(1);
        assert_eq!(call(app, "/work").await.status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(slots.available_permits(), 2);
    }

    #[tokio::test]
    async fn inflight_cancellation_and_error_return_capacity() {
        let slots = Arc::new(Semaphore::new(1));
        let entered = Arc::new(Semaphore::new(0));
        let app = fixture(slots.clone(), entered.clone(), Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
        let pending = tokio::spawn(call(app.clone(), "/work"));
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.acquire()).await.unwrap().unwrap().forget();
        assert_eq!(slots.available_permits(), 0);
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(call(app, "/error").await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn inflight_closed_admission_denies_without_handler_execution() {
        let slots = Arc::new(Semaphore::new(1));
        slots.close();
        let calls = Arc::new(AtomicUsize::new(0));
        let app = fixture(slots, Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)), calls.clone());
        assert_eq!(call(app.clone(), "/work").await.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(call(app, "/health").await.status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

mod bounded_rate {
    use super::*;

    #[tokio::test]
    async fn refill_clock_is_sampled_after_each_bucket_lock() {
        use std::{future::{poll_fn, Future}, task::Poll};
        // Poll once while the relevant lock is held: the request must wait.
        async fn pending_once(f: std::pin::Pin<&mut impl Future<Output = bool>>) {
            let mut f = f;
            poll_fn(|cx| {
                assert!(f.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
        }
        let limiter = RateLimiter::new(0.0, 2);
        assert!(limiter.check_ingress(ip(1)).await);
        assert!(limiter.check_credential("fixture").await);

        let mut buckets = limiter.ip_buckets.lock().await;
        let mut request = Box::pin(limiter.check_ingress(ip(1)));
        pending_once(request.as_mut()).await;
        let marker = Instant::now();
        buckets.get_mut(&ip(1)).unwrap().last_refill = marker;
        drop(buckets);
        assert!(request.await);
        let buckets = limiter.ip_buckets.lock().await;
        assert!(buckets[&ip(1)].last_refill >= marker);
        assert_eq!(buckets[&ip(1)].tokens, 0.0);
        drop(buckets);

        let mut bucket = limiter.global_bucket.lock().await;
        let mut request = Box::pin(limiter.check_ingress(ip(2)));
        pending_once(request.as_mut()).await;
        let marker = Instant::now();
        bucket.last_refill = marker;
        let remaining = bucket.tokens;
        drop(bucket);
        assert!(request.await);
        let bucket = limiter.global_bucket.lock().await;
        assert!(bucket.last_refill >= marker);
        assert_eq!(bucket.tokens, remaining - 1.0);
        drop(bucket);

        let mut buckets = limiter.key_buckets.lock().await;
        let mut request = Box::pin(limiter.check_credential("fixture"));
        pending_once(request.as_mut()).await;
        let marker = Instant::now();
        buckets.get_mut("fixture").unwrap().last_refill = marker;
        drop(buckets);
        assert!(request.await);
        let buckets = limiter.key_buckets.lock().await;
        assert!(buckets["fixture"].last_refill >= marker);
        assert_eq!(buckets["fixture"].tokens, 8.0);
    }

    #[test]
    fn rate_configuration_rejects_invalid_values_without_echoing_input() {
        for rate in ["NaN", "inf", "-inf", "-1", "1e308", "1e999", "", "not-a-rate"] {
            let error = rate_limit_config(Ok(rate.into()), Ok("2".into())).unwrap_err();
            assert!(error.starts_with("CITADEL_RATE_LIMIT_RPS") || error == "invalid CITADEL_RATE_LIMIT_RPS");
        }
        for burst in ["-1", "4294967296", "1.5", "", "not-a-burst"] {
            assert_eq!(rate_limit_config(Ok("1".into()), Ok(burst.into())).unwrap_err(),
                "invalid CITADEL_RATE_LIMIT_BURST");
        }
        let bad_encoding = || Err(std::env::VarError::NotUnicode(std::ffi::OsString::from("fixture")));
        assert!(rate_limit_config(bad_encoding(), Ok("2".into())).is_err());
        assert!(rate_limit_config(Ok("1".into()), bad_encoding()).is_err());
    }

    #[test]
    fn rate_configuration_defaults_only_when_absent() {
        let missing = || Err(std::env::VarError::NotPresent);
        assert_eq!(rate_limit_config(missing(), missing()).unwrap(), (20.0, 50));
        assert_eq!(rate_limit_config(Ok("0.125".into()), missing()).unwrap(), (0.125, 50));
        assert_eq!(rate_limit_config(missing(), Ok(u32::MAX.to_string())).unwrap(), (20.0, u32::MAX));
        assert!(!valid_rate(f64::MAX));
    }

    #[tokio::test]
    async fn configured_zero_rate_and_burst_preserve_admission_contract() {
        let (rate, burst) = rate_limit_config(Ok("0".into()), Ok("1".into())).unwrap();
        let limiter = RateLimiter::new(rate, burst);
        assert!(limiter.check_ingress(ip(1)).await);
        assert!(!limiter.check_ingress(ip(1)).await);
        for _ in 0..5 { assert!(limiter.check_credential("fixture").await); }
        assert!(!limiter.check_credential("fixture").await);
        let (rate, burst) = rate_limit_config(Ok("20".into()), Ok("0".into())).unwrap();
        let limiter = RateLimiter::new(rate, burst);
        assert!(!limiter.check_ingress(ip(1)).await);
        assert!(!limiter.check_credential("fixture").await);
    }

    fn ip(n: u8) -> IpAddr { IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, n)) }

    #[tokio::test]
    async fn ip_capacity_denies_new_identity_preserves_existing_budget() {
        let mut limiter = RateLimiter::new(0.0, 2);
        limiter.max_bucket_entries = 2;
        assert!(limiter.check_ingress(ip(1)).await);
        assert!(limiter.check_ingress(ip(2)).await);
        assert!(!limiter.check_ingress(ip(3)).await);
        assert_eq!(limiter.ip_buckets.lock().await.len(), 2);
        assert!(limiter.check_ingress(ip(1)).await);
        assert!(!limiter.check_ingress(ip(1)).await);
        assert!(limiter.check_ingress(ip(2)).await);
    }

    #[tokio::test]
    async fn credential_capacity_and_idle_reclamation() {
        let mut limiter = RateLimiter::new(1.0, 100);
        limiter.max_bucket_entries = 2;
        assert!(limiter.check_credential("fixture-a").await);
        assert!(limiter.check_credential("fixture-b").await);
        assert!(!limiter.check_credential("fixture-c").await);
        assert_eq!(limiter.key_buckets.lock().await.len(), 2);
        assert!(limiter.check_credential("fixture-a").await);
        limiter.key_buckets.lock().await.get_mut("fixture-b").unwrap().last_refill =
            Instant::now() - std::time::Duration::from_secs(301);
        cleanup_rate_limiter(&limiter).await;
        assert!(limiter.check_credential("fixture-c").await);
        assert!(!limiter.key_buckets.lock().await.contains_key("fixture-b"));
        assert_eq!(limiter.key_buckets.lock().await.len(), 2);
    }

    #[tokio::test]
    async fn concurrent_admission_never_exceeds_cap() {
        let mut limiter = RateLimiter::new(0.0, 100);
        limiter.max_bucket_entries = 4;
        let limiter = Arc::new(limiter);
        let mut tasks = Vec::new();
        for n in 1..=16 {
            let limiter = limiter.clone();
            tasks.push(tokio::spawn(async move { limiter.check_ingress(ip(n)).await }));
        }
        let mut accepted = 0;
        for task in tasks { accepted += usize::from(task.await.unwrap()); }
        assert_eq!(accepted, 4);
        assert_eq!(limiter.ip_buckets.lock().await.len(), 4);
    }

    #[tokio::test]
    async fn idle_cleanup_preserves_depleted_slow_and_zero_refill_budgets() {
        for rate in [0.0, 0.0001] {
            let limiter = RateLimiter::new(rate, 2);
            assert!(limiter.check_ingress(ip(1)).await);
            assert!(limiter.check_credential("fixture").await);
            limiter.ip_buckets.lock().await.get_mut(&ip(1)).unwrap().last_refill =
                Instant::now() - std::time::Duration::from_secs(301);
            limiter.key_buckets.lock().await.get_mut("fixture").unwrap().last_refill =
                Instant::now() - std::time::Duration::from_secs(301);
            cleanup_rate_limiter(&limiter).await;
            assert_eq!(limiter.ip_buckets.lock().await.len(), 1);
            assert_eq!(limiter.key_buckets.lock().await.len(), 1);
            assert!(limiter.check_ingress(ip(1)).await);
            assert!(!limiter.check_ingress(ip(1)).await);
            for _ in 0..9 { assert!(limiter.check_credential("fixture").await); }
            assert!(!limiter.check_credential("fixture").await);
        }
    }

    #[tokio::test]
    async fn full_range_burst_does_not_overflow() {
        let limiter = RateLimiter::new(0.0, u32::MAX);
        assert!(limiter.check_ingress(ip(1)).await);
        assert!(limiter.check_credential("fixture").await);
        assert_eq!(limiter.global_bucket.lock().await.tokens, f64::from(u32::MAX) * 10.0 - 1.0);
        assert_eq!(limiter.key_buckets.lock().await["fixture"].tokens, f64::from(u32::MAX) * 5.0 - 1.0);
    }
}

mod rate_accounting {
    use super::*;

    async fn app() -> Router {
        test_app_with_limits("2", "0").await
    }

    async fn call(app: &Router, n: u8, authenticated: bool, path: &str) -> Response {
        let mut request = if authenticated { req_get(path) } else {
            Request::builder().uri(path).body(Body::empty()).unwrap()
        };
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, n], 1234))));
        app.clone().oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn authenticated_ip_budget_is_charged_once_health_is_exempt() {
        let app = app().await;
        for _ in 0..2 {
            assert_eq!(call(&app, 1, true, "/api/status").await.status(), StatusCode::OK);
        }
        let denied = call(&app, 1, true, "/api/status").await;
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(denied.headers()[header::RETRY_AFTER], "1");
        assert_eq!(call(&app, 1, false, "/health").await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn credential_budget_is_shared_across_ips() {
        let app = app().await;
        for n in 1..=10 {
            assert_eq!(call(&app, n, true, "/api/status").await.status(), StatusCode::OK);
        }
        let denied = call(&app, 11, true, "/api/status").await;
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(denied.headers()[header::RETRY_AFTER], "1");
    }

    #[tokio::test]
    async fn global_budget_counts_authenticated_and_unauthenticated_once() {
        let app = app().await;
        for n in 1..=20 {
            let authenticated = n <= 10;
            assert_eq!(call(&app, n, authenticated, "/api/status").await.status(),
                if authenticated { StatusCode::OK } else { StatusCode::UNAUTHORIZED });
        }
        assert_eq!(call(&app, 21, false, "/api/status").await.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}
mod bounded_request_body {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Chunks(std::collections::VecDeque<Result<Bytes, std::io::Error>>);
    impl axum::body::HttpBody for Chunks {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>)
            -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|chunk| chunk.map(http_body::Frame::data)))
        }
    }

    fn fixture(calls: Arc<AtomicUsize>) -> Router {
        Router::new().route("/body", post(move |request: Request<Body>| async move {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(request.headers()["x-fixture"], "preserved");
            assert_eq!(*request.extensions().get::<u32>().unwrap(), 42);
            let bytes = axum::body::to_bytes(request.into_body(), MAX_REQUEST_BODY_BYTES).await.unwrap();
            (StatusCode::OK, bytes)
        }))
        .layer(middleware::from_fn(request_body_middleware))
    }

    fn request(body: Body) -> Request<Body> {
        let mut request = Request::builder().method("POST").uri("/body")
            .header("x-fixture", "preserved").body(body).unwrap();
        request.extensions_mut().insert(42u32);
        request
    }

    #[tokio::test]
    async fn body_limit_accepts_exact_boundary_and_preserves_request() {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = fixture(calls.clone());
        for size in [0, 1, MAX_REQUEST_BODY_BYTES] {
            let expected = Bytes::from(vec![b'x'; size]);
            let response = app.clone().oneshot(request(Body::from(expected.clone()))).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.into_body().collect().await.unwrap().to_bytes(), expected);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn body_limit_bounds_actual_chunks_and_redacts_read_errors() {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = fixture(calls.clone());
        let chunks = Chunks([Ok(Bytes::from(vec![b'x'; MAX_REQUEST_BODY_BYTES])), Ok(Bytes::from_static(b"x"))].into());
        let response = app.clone().oneshot(request(Body::new(chunks))).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!response.headers().contains_key(header::RETRY_AFTER));
        let result = json(response).await;
        assert_eq!(result["error"], "request body exceeds 2097152 bytes");
        assert!(result["request_id"].as_str().is_some_and(|s| !s.is_empty()));
        let chunks = Chunks([Err(std::io::Error::other("fixture transport detail"))].into());
        let response = app.oneshot(request(Body::new(chunks))).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json(response).await["error"], "request body could not be read");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn body_limit_live_router_preserves_auth_health_and_no_mutation() {
        let app = test_app().await;
        let before = json(app.clone().oneshot(req_get("/api/keys")).await.unwrap()).await;
        let mut oversized = req_post("/api/keys", serde_json::json!({}));
        *oversized.body_mut() = Body::from(vec![b' '; MAX_REQUEST_BODY_BYTES + 1]);
        assert_eq!(app.clone().oneshot(oversized).await.unwrap().status(), StatusCode::PAYLOAD_TOO_LARGE);
        let after = json(app.clone().oneshot(req_get("/api/keys")).await.unwrap()).await;
        assert_eq!(before, after);
        let unauthenticated = Request::builder().method("POST").uri("/api/keys")
            .body(Body::from(vec![b' '; MAX_REQUEST_BODY_BYTES + 1])).unwrap();
        assert_eq!(app.clone().oneshot(unauthenticated).await.unwrap().status(), StatusCode::UNAUTHORIZED);
        let health = Request::builder().uri("/health?probe=1")
            .body(Body::new(Chunks([Err(std::io::Error::other("unused fixture body"))].into()))).unwrap();
        assert_eq!(app.oneshot(health).await.unwrap().status(), StatusCode::OK);
    }
}
