use super::*;
use crate::{FileBackend, InMemoryAuditSink, InMemoryBackend};
use std::sync::atomic::{AtomicU8, Ordering};

fn store(backend: Arc<dyn StorageBackend>) -> Keystore {
    Keystore::with_master_key(backend, Arc::new(InMemoryAuditSink::new()), [0x42; 32])
}

async fn active_key(ks: &Keystore) -> KeyId {
    let id = ks
        .generate("scheduled", KeyType::Root, None, None)
        .await
        .unwrap();
    ks.activate(&id).await.unwrap();
    id
}

#[tokio::test]
async fn durable_completion_preserves_old_and_new_records_and_retries() {
    let directory = tempfile::tempdir().unwrap();
    let ks = store(Arc::new(FileBackend::new(directory.path()).unwrap()));
    let mut parent = None;
    for kind in [
        KeyType::Root,
        KeyType::Domain,
        KeyType::KeyEncrypting,
        KeyType::DataEncrypting,
    ] {
        let key = ks
            .generate("scheduled-record", kind, None, parent)
            .await
            .unwrap();
        ks.activate(&key).await.unwrap();
        parent = Some(key);
    }
    let id = parent.unwrap();
    let aad = Aad::raw(b"scheduled");
    let context = Context::raw(b"scheduled");
    let purpose = CiphertextPurpose::StoredRecordV1("invoice");
    let original = ks
        .encrypt_for(&id, b"original invoice", &aad, &context, purpose)
        .await
        .unwrap();
    let due = Timestamp::now() + jiff::SignedDuration::from_secs(10);
    let scheduled = ks
        .schedule_rotation(&id, "rotate-one", 0, due, "reader-admin")
        .await
        .unwrap();
    assert_eq!(scheduled.scheduled_revision, 1);
    assert_eq!(
        ks.run_scheduled_rotation(
            &id,
            "rotate-one",
            1,
            due - jiff::SignedDuration::from_secs(1)
        )
        .await
        .unwrap()
        .status,
        ScheduledRotationStatus::Pending
    );
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 1);
    drop(ks);

    let ks = store(Arc::new(FileBackend::new(directory.path()).unwrap()));
    let completed = ks
        .run_scheduled_rotation(&id, "rotate-one", 1, due)
        .await
        .unwrap();
    assert_eq!(completed.status, ScheduledRotationStatus::Completed);
    assert_eq!(completed.result_version, Some(2));
    assert_eq!(completed.result_revision, Some(2));
    let newer = ks
        .encrypt_for(&id, b"amended invoice", &aad, &context, purpose)
        .await
        .unwrap();
    assert_eq!(newer.key_version, 2);
    assert_eq!(
        ks.decrypt_for(&original, &aad, &context, purpose)
            .await
            .unwrap(),
        b"original invoice"
    );
    assert_eq!(
        ks.decrypt_for(&newer, &aad, &context, purpose)
            .await
            .unwrap(),
        b"amended invoice"
    );
    let mut legacy = serde_json::to_value(ks.get(&id).await.unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("rotation_schedule");
    assert!(serde_json::from_value::<KeyMetadata>(legacy)
        .unwrap()
        .rotation_schedule
        .is_none());
    drop(ks);

    let reopened = store(Arc::new(FileBackend::new(directory.path()).unwrap()));
    assert_eq!(
        reopened
            .run_scheduled_rotation(&id, "rotate-one", 1, due)
            .await
            .unwrap(),
        completed
    );
    assert_eq!(
        reopened
            .schedule_rotation(&id, "rotate-one", 0, due, "reader-admin")
            .await
            .unwrap(),
        completed
    );
    assert_eq!(reopened.get(&id).await.unwrap().versions.len(), 2);
}

#[tokio::test]
async fn concurrent_registration_and_runners_publish_one_version() {
    let ks = Arc::new(store(Arc::new(InMemoryBackend::new())));
    let id = active_key(&ks).await;
    let due = Timestamp::now();
    let (a, b) = tokio::join!(
        ks.schedule_rotation(&id, "one", 0, due, "admin"),
        ks.schedule_rotation(&id, "two", 0, due, "admin")
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let schedule = a.or(b).unwrap();
    let mut workers = Vec::new();
    for _ in 0..12 {
        let (ks, id, schedule) = (ks.clone(), id.clone(), schedule.clone());
        workers.push(tokio::spawn(async move {
            ks.run_scheduled_rotation(
                &id,
                &schedule.operation_id,
                schedule.scheduled_revision,
                due,
            )
            .await
        }));
    }
    for worker in workers {
        let result = worker.await.unwrap().unwrap();
        assert_eq!(result.status, ScheduledRotationStatus::Completed);
        assert_eq!(result.result_version, Some(2));
    }
    let metadata = ks.get(&id).await.unwrap();
    assert_eq!(metadata.versions.len(), 2);
    assert_eq!(metadata.primary_revision, 2);
}

#[tokio::test]
async fn immutable_parameters_and_stale_observations_cannot_reuse_a_job() {
    let ks = store(Arc::new(InMemoryBackend::new()));
    let id = active_key(&ks).await;
    let due = Timestamp::now();
    let first = ks
        .schedule_rotation(&id, "one", 0, due, "original-admin")
        .await
        .unwrap();
    assert!(ks
        .schedule_rotation(
            &id,
            "one",
            0,
            due + jiff::SignedDuration::from_secs(1),
            "original-admin"
        )
        .await
        .is_err());
    assert!(ks
        .schedule_rotation(&id, "one", 0, due, "other-admin")
        .await
        .is_err());
    assert!(ks
        .schedule_rotation(&id, "two", 1, due, "original-admin")
        .await
        .is_err());
    ks.block_scheduled_rotation(&id, "one", first.scheduled_revision, "issuer denied")
        .await
        .unwrap();
    let second = ks
        .schedule_rotation(&id, "two", 1, due, "other-admin")
        .await
        .unwrap();
    assert!(ks
        .schedule_rotation(&id, "one", 0, due, "original-admin")
        .await
        .is_err());
    ks.block_scheduled_rotation(&id, "two", second.scheduled_revision, "issuer denied")
        .await
        .unwrap();
    let replacement = ks
        .schedule_rotation(&id, "one", 2, due, "new-admin")
        .await
        .unwrap();
    assert_eq!(replacement.scheduled_revision, 3);
    assert!(ks
        .block_scheduled_rotation(&id, "one", first.scheduled_revision, "stale denial")
        .await
        .is_err());
    assert!(ks
        .run_scheduled_rotation(&id, "one", first.scheduled_revision, due)
        .await
        .is_err());
    assert_eq!(ks.scheduled_rotation(&id).await.unwrap(), Some(replacement));
    let result = ks.run_scheduled_rotation(&id, "one", 3, due).await.unwrap();
    assert_eq!(
        (result.result_version, result.result_revision),
        (Some(2), Some(4))
    );
}

#[tokio::test]
async fn changed_revision_and_lifecycle_block_rotation() {
    let backend = Arc::new(InMemoryBackend::new());
    let ks = store(backend.clone());
    let due = Timestamp::now();
    let id = active_key(&ks).await;
    ks.schedule_rotation(&id, "revision", 0, due, "admin")
        .await
        .unwrap();
    ks.rotate_if_revision(&id, 1).await.unwrap();
    let blocked = ks
        .run_scheduled_rotation(&id, "revision", 1, due)
        .await
        .unwrap();
    assert_eq!(blocked.status, ScheduledRotationStatus::Blocked);
    assert_eq!(blocked.failure.as_deref(), Some("primary revision changed"));
    assert_eq!(ks.get(&id).await.unwrap().versions.len(), 2);

    let revoked = active_key(&ks).await;
    ks.schedule_rotation(&revoked, "revoked", 0, due, "admin")
        .await
        .unwrap();
    ks.revoke(&revoked, "test retirement").await.unwrap();
    assert_eq!(
        ks.run_scheduled_rotation(&revoked, "revoked", 1, due)
            .await
            .unwrap()
            .status,
        ScheduledRotationStatus::Blocked
    );
    assert_eq!(ks.get(&revoked).await.unwrap().versions.len(), 1);

    let resumed = active_key(&ks).await;
    ks.schedule_rotation(&resumed, "resumed", 0, due, "admin")
        .await
        .unwrap();
    let mut suspended = ks.get(&resumed).await.unwrap();
    suspended.state = KeyState::Suspended;
    backend.put(&suspended).unwrap();
    ks.activate(&resumed).await.unwrap();
    assert_eq!(
        ks.run_scheduled_rotation(&resumed, "resumed", 1, due)
            .await
            .unwrap()
            .status,
        ScheduledRotationStatus::Blocked
    );
    assert_eq!(ks.get(&resumed).await.unwrap().versions.len(), 1);
}

#[derive(Default)]
struct InterruptedBackend {
    inner: InMemoryBackend,
    failure: AtomicU8,
}

impl StorageBackend for InterruptedBackend {
    fn get(&self, id: &KeyId) -> Result<Option<KeyMetadata>, KeystoreError> {
        self.inner.get(id)
    }
    fn put(&self, metadata: &KeyMetadata) -> Result<(), KeystoreError> {
        match self.failure.swap(0, Ordering::SeqCst) {
            1 => Err(KeystoreError::StorageError(
                "injected failure before publication".into(),
            )),
            2 => {
                self.inner.put(metadata)?;
                Err(KeystoreError::StorageError(
                    "injected ambiguous acknowledgement".into(),
                ))
            }
            _ => self.inner.put(metadata),
        }
    }
    fn delete(&self, id: &KeyId) -> Result<(), KeystoreError> {
        self.inner.delete(id)
    }
    fn list(&self) -> Result<Vec<KeyMetadata>, KeystoreError> {
        self.inner.list()
    }
    fn list_by_state(&self, state: KeyState) -> Result<Vec<KeyMetadata>, KeystoreError> {
        self.inner.list_by_state(state)
    }
    fn list_by_parent(&self, id: &KeyId) -> Result<Vec<KeyMetadata>, KeystoreError> {
        self.inner.list_by_parent(id)
    }
}

#[tokio::test]
async fn publication_failure_and_ambiguous_completion_are_retry_safe() {
    let backend = Arc::new(InterruptedBackend::default());
    let ks = store(backend.clone());
    let id = active_key(&ks).await;
    let due = Timestamp::now();
    backend.failure.store(1, Ordering::SeqCst);
    assert!(ks
        .schedule_rotation(&id, "one", 0, due, "admin")
        .await
        .is_err());
    assert_eq!(ks.get(&id).await.unwrap().primary_revision, 0);
    assert!(ks.scheduled_rotation(&id).await.unwrap().is_none());
    ks.schedule_rotation(&id, "one", 0, due, "admin")
        .await
        .unwrap();
    backend.failure.store(1, Ordering::SeqCst);
    assert!(ks.run_scheduled_rotation(&id, "one", 1, due).await.is_err());
    let pending = ks.get(&id).await.unwrap();
    assert_eq!(pending.versions.len(), 1);
    assert_eq!(
        pending.rotation_schedule.unwrap().status,
        ScheduledRotationStatus::Pending
    );
    backend.failure.store(2, Ordering::SeqCst);
    assert!(ks.run_scheduled_rotation(&id, "one", 1, due).await.is_err());
    let committed = ks.get(&id).await.unwrap();
    assert_eq!(committed.versions.len(), 2);
    assert_eq!(
        committed.rotation_schedule.unwrap().status,
        ScheduledRotationStatus::Completed
    );
    drop(ks);
    let reopened = store(backend);
    assert_eq!(
        reopened
            .run_scheduled_rotation(&id, "one", 1, due)
            .await
            .unwrap()
            .result_version,
        Some(2)
    );
    assert_eq!(reopened.get(&id).await.unwrap().versions.len(), 2);
}

#[tokio::test]
async fn cancellation_and_worker_publish_one_terminal_outcome() {
    let ks = store(Arc::new(InMemoryBackend::new()));
    for round in 0..8 {
        let id = active_key(&ks).await;
        let now = Timestamp::now();
        let initial = ks.get(&id).await.unwrap();
        let job = ks
            .schedule_rotation(&id, "race", initial.primary_revision, now, "issuer")
            .await
            .unwrap();
        let cancel = ks.cancel_scheduled_rotation(&id, "race", job.scheduled_revision, "manager");
        let execute = ks.run_scheduled_rotation(&id, "race", job.scheduled_revision, now);
        let (cancelled, ran) = if round % 2 == 0 {
            tokio::join!(biased; cancel, execute)
        } else {
            let (ran, cancelled) = tokio::join!(biased; execute, cancel);
            (cancelled, ran)
        };
        let finished = ran.unwrap();
        let state = ks.get(&id).await.unwrap();
        match finished.status {
            ScheduledRotationStatus::Cancelled => {
                assert_eq!(cancelled.unwrap(), finished);
                assert_eq!(state.current_version, initial.current_version);
            }
            ScheduledRotationStatus::Completed => {
                assert!(cancelled.is_err());
                assert_eq!(state.current_version, initial.current_version + 1);
            }
            _ => panic!("unexpected terminal outcome"),
        }
        assert_eq!(state.rotation_schedule.as_ref(), Some(&finished));
        assert_eq!(Some(state.primary_revision), finished.result_revision);
    }
}

#[path = "recurring_rotation_tests.rs"]
mod recurring;
