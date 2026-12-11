use super::*;

#[tokio::test]
async fn recurring_clock_boundaries_reopen_and_historical_message() {
    let directory = tempfile::tempdir().unwrap();
    let ks = store(Arc::new(FileBackend::new(directory.path()).unwrap()));
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
    ] {
        let id = ks
            .generate("recurring-invoice", kind, None, parent)
            .await
            .unwrap();
        ks.activate(&id).await.unwrap();
        parent = Some(id);
    }
    let id = parent.unwrap();
    let aad = Aad::raw(b"invoice");
    let context = Context::raw(b"recurring");
    let purpose = CiphertextPurpose::StoredRecordV1("invoice");
    let original = ks
        .encrypt_for(&id, b"original invoice\0\xff", &aad, &context, purpose)
        .await
        .unwrap();
    let anchor: Timestamp = "2030-01-01T00:00:00Z".parse().unwrap();
    let job = ks
        .schedule_rotation_with_period(&id, "cadence", 0, anchor, "issuer", Some(60))
        .await
        .unwrap();
    assert_eq!(job.due_at(), anchor);
    let early = anchor - jiff::SignedDuration::from_nanos(1);
    assert_eq!(
        ks.run_scheduled_rotation(&id, "cadence", 1, early)
            .await
            .unwrap(),
        job
    );
    let first = ks
        .run_scheduled_rotation(&id, "cadence", 1, anchor)
        .await
        .unwrap();
    assert_eq!(first.status, ScheduledRotationStatus::Pending);
    assert_eq!(first.result_version, Some(2));
    assert_eq!(first.recurrence.as_ref().unwrap().completed_rotations, 1);
    assert_eq!(first.due_at(), anchor + jiff::SignedDuration::from_secs(60));
    assert_eq!(
        ks.run_scheduled_rotation(&id, "cadence", 1, anchor)
            .await
            .unwrap(),
        first
    );
    assert_eq!(
        ks.schedule_rotation_with_period(&id, "cadence", 0, anchor, "issuer", Some(60))
            .await
            .unwrap(),
        first
    );
    assert!(ks
        .schedule_rotation_with_period(&id, "cadence", 0, anchor, "issuer", Some(61))
        .await
        .is_err());
    drop(ks);
    let ks = store(Arc::new(FileBackend::new(directory.path()).unwrap()));
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 2);
    assert_eq!(
        ks.run_scheduled_rotation(
            &id,
            "cadence",
            1,
            anchor + jiff::SignedDuration::from_secs(59)
        )
        .await
        .unwrap(),
        first
    );
    let second = ks
        .run_scheduled_rotation(
            &id,
            "cadence",
            1,
            anchor + jiff::SignedDuration::from_secs(60),
        )
        .await
        .unwrap();
    assert_eq!(second.result_version, Some(3));
    assert_eq!(second.recurrence.as_ref().unwrap().completed_rotations, 2);
    let late = anchor + jiff::SignedDuration::from_secs(245);
    let caught_up = ks
        .run_scheduled_rotation(&id, "cadence", 1, late)
        .await
        .unwrap();
    assert_eq!(
        caught_up.result_version,
        Some(4),
        "missed periods produce one rotation"
    );
    assert_eq!(
        caught_up.due_at(),
        anchor + jiff::SignedDuration::from_secs(300)
    );
    assert_eq!(
        caught_up.recurrence.as_ref().unwrap().completed_rotations,
        3
    );
    assert_eq!(caught_up.required_primary_revision(), 4);
    assert_eq!(
        ks.run_scheduled_rotation(&id, "cadence", 1, late)
            .await
            .unwrap(),
        caught_up
    );
    assert_eq!(
        ks.decrypt_for(&original, &aad, &context, purpose)
            .await
            .unwrap(),
        b"original invoice\0\xff"
    );
    let cancelled = ks
        .cancel_scheduled_rotation(&id, "cadence", 1, "issuer")
        .await
        .unwrap();
    assert_eq!(cancelled.status, ScheduledRotationStatus::Cancelled);
    assert_eq!(
        ks.cancel_scheduled_rotation(&id, "cadence", 1, "issuer")
            .await
            .unwrap(),
        cancelled
    );
    assert_eq!(
        ks.run_scheduled_rotation(
            &id,
            "cadence",
            1,
            late + jiff::SignedDuration::from_secs(10000)
        )
        .await
        .unwrap(),
        cancelled
    );
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 4);
}

#[tokio::test]
async fn recurring_ambiguous_publication_and_concurrent_ticks_do_not_duplicate() {
    let backend = Arc::new(InterruptedBackend::default());
    let ks = Arc::new(store(backend.clone()));
    let id = active_key(&ks).await;
    let anchor: Timestamp = "2030-01-01T00:00:00Z".parse().unwrap();
    ks.schedule_rotation_with_period(&id, "cadence", 0, anchor, "issuer", Some(10))
        .await
        .unwrap();
    backend.failure.store(2, Ordering::SeqCst);
    assert!(ks
        .run_scheduled_rotation(&id, "cadence", 1, anchor)
        .await
        .is_err());
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 2);
    let retained = ks
        .run_scheduled_rotation(&id, "cadence", 1, anchor)
        .await
        .unwrap();
    assert_eq!(retained.recurrence.as_ref().unwrap().completed_rotations, 1);
    let next = anchor + jiff::SignedDuration::from_secs(10);
    backend.failure.store(1, Ordering::SeqCst);
    assert!(ks
        .run_scheduled_rotation(&id, "cadence", 1, next)
        .await
        .is_err());
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 2);
    let mut runners = Vec::new();
    for _ in 0..16 {
        let ks = ks.clone();
        let id = id.clone();
        runners.push(tokio::spawn(async move {
            ks.run_scheduled_rotation(&id, "cadence", 1, next)
                .await
                .unwrap()
        }));
    }
    for runner in runners {
        assert_eq!(runner.await.unwrap().result_version, Some(3));
    }
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 3);
    let (cancel, tick) = tokio::join!(
        ks.cancel_scheduled_rotation(&id, "cadence", 1, "issuer"),
        ks.run_scheduled_rotation(
            &id,
            "cadence",
            1,
            next + jiff::SignedDuration::from_secs(10)
        ),
    );
    assert_eq!(cancel.unwrap().status, ScheduledRotationStatus::Cancelled);
    assert!(tick.is_ok());
    assert_eq!(
        ks.scheduled_rotation(&id).await.unwrap().unwrap().status,
        ScheduledRotationStatus::Cancelled
    );
    assert!((3..=4).contains(&ks.get(&id).await.unwrap().versions.len()));
}

#[tokio::test]
async fn recurring_invalid_period_and_changed_key_state_fail_before_rotation() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = store(backend.clone());
    let id = active_key(&ks).await;
    let anchor = Timestamp::now();
    assert!(ks
        .schedule_rotation_with_period(&id, "zero", 0, anchor, "issuer", Some(0))
        .await
        .is_err());
    assert!(ks
        .schedule_rotation_with_period(&id, "overflow", 0, Timestamp::MAX, "issuer", Some(1))
        .await
        .is_err());
    assert_eq!(ks.get(&id).await.unwrap().primary_revision, 0);
    ks.schedule_rotation_with_period(&id, "cadence", 0, anchor, "issuer", Some(10))
        .await
        .unwrap();
    ks.set_version_disabled(&id, 1, true, 1).await.unwrap();
    let blocked = ks
        .run_scheduled_rotation(&id, "cadence", 1, anchor)
        .await
        .unwrap();
    assert_eq!(blocked.status, ScheduledRotationStatus::Blocked);
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 1);
    let other = active_key(&ks).await;
    ks.schedule_rotation_with_period(&other, "revoked", 0, anchor, "issuer", Some(10))
        .await
        .unwrap();
    ks.revoke(&other, "test").await.unwrap();
    assert_eq!(
        ks.run_scheduled_rotation(&other, "revoked", 1, anchor)
            .await
            .unwrap()
            .status,
        ScheduledRotationStatus::Blocked
    );
    assert_eq!(ks.get(&other).await.unwrap().versions.len(), 1);
}

#[tokio::test]
async fn old_one_shot_records_omit_recurrence_and_keep_their_contract() {
    let ks = store(Arc::new(InMemoryBackend::new()));
    let id = active_key(&ks).await;
    let due = Timestamp::now();
    let scheduled = ks
        .schedule_rotation(&id, "legacy", 0, due, "issuer")
        .await
        .unwrap();
    let bytes = serde_json::to_vec(&scheduled).unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&bytes)
        .unwrap()
        .get("recurrence")
        .is_none());
    let decoded: ScheduledRotation = serde_json::from_slice(&bytes).unwrap();
    assert!(decoded.recurrence.is_none());
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
    let action = AuditAction::RotationScheduled {
        operation_id: "legacy".into(),
        issuer_key_id: "issuer".into(),
        scheduled_revision: 1,
        rotate_at: due,
        period_seconds: None,
    };
    let audit_bytes = serde_json::to_vec(&action).unwrap();
    assert!(serde_json::to_value(&action).unwrap()["RotationScheduled"]
        .get("period_seconds")
        .is_none());
    let decoded_action: AuditAction = serde_json::from_slice(&audit_bytes).unwrap();
    assert_eq!(serde_json::to_vec(&decoded_action).unwrap(), audit_bytes);
    let completed = ks
        .run_scheduled_rotation(&id, "legacy", 1, due)
        .await
        .unwrap();
    assert_eq!(completed.status, ScheduledRotationStatus::Completed);
    assert_eq!(
        ks.run_scheduled_rotation(&id, "legacy", 1, due + jiff::SignedDuration::from_secs(100))
            .await
            .unwrap(),
        completed
    );
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 2);
}

#[tokio::test]
async fn recurring_state_corruption_blocks_without_a_new_version() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = store(backend.clone());
    let id = active_key(&ks).await;
    let due = Timestamp::now();
    ks.schedule_rotation_with_period(&id, "invalid-state", 0, due, "issuer", Some(10))
        .await
        .unwrap();
    let mut metadata = ks.get(&id).await.unwrap();
    metadata
        .rotation_schedule
        .as_mut()
        .unwrap()
        .recurrence
        .as_mut()
        .unwrap()
        .completed_rotations = u64::MAX;
    backend.put(&metadata).unwrap();
    let result = ks
        .run_scheduled_rotation(&id, "invalid-state", 1, due)
        .await
        .unwrap();
    assert_eq!(result.status, ScheduledRotationStatus::Blocked);
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 1);
}

#[tokio::test]
async fn recurring_rotation_does_not_run_under_a_revoked_domain() {
    let ks = store(Arc::new(InMemoryBackend::new()));
    let root = active_key(&ks).await;
    let domain = ks
        .generate("domain", KeyType::Domain, None, Some(root))
        .await
        .unwrap();
    ks.activate(&domain).await.unwrap();
    let parent = ks
        .generate("parent", KeyType::KeyEncrypting, None, Some(domain.clone()))
        .await
        .unwrap();
    ks.activate(&parent).await.unwrap();
    let id = ks
        .generate("child", KeyType::DataEncrypting, None, Some(parent))
        .await
        .unwrap();
    ks.activate(&id).await.unwrap();
    let due = Timestamp::now();
    ks.schedule_rotation_with_period(&id, "domain-policy", 0, due, "issuer", Some(10))
        .await
        .unwrap();
    ks.revoke(&domain, "withdraw domain").await.unwrap();
    assert_eq!(
        ks.run_scheduled_rotation(&id, "domain-policy", 1, due)
            .await
            .unwrap()
            .status,
        ScheduledRotationStatus::Blocked
    );
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 1);
}
