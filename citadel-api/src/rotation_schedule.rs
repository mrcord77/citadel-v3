//! Explicit one-shot and periodic software rotation. Persisted schedule state belongs to the keystore.
use super::*;
use citadel_keystore::{ScheduledRotation, ScheduledRotationStatus};
use std::collections::BTreeMap;
use std::sync::Mutex as QueueMutex;

const ROUTE: &str = "/api/v2/kms/keys/:id/rotation-schedule";
const MAX_DUE_PER_TICK: usize = 64;

#[derive(Clone)]
struct Queued {
    operation_id: String,
    scheduled_revision: u64,
    rotate_at: jiff::Timestamp,
}

pub(super) struct Scheduler {
    enabled: bool,
    pending: QueueMutex<BTreeMap<String, Queued>>,
    cursor: QueueMutex<Option<String>>,
}

impl Scheduler {
    pub async fn configured(keystore: &Keystore) -> Result<Self, String> {
        let enabled = match std::env::var("CITADEL_ENABLE_SCHEDULED_ROTATION").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("0") => false,
            Ok("1") => true,
            _ => return Err("CITADEL_ENABLE_SCHEDULED_ROTATION must be 0 or 1".into()),
        };
        let scheduler = Self {
            enabled,
            pending: QueueMutex::new(BTreeMap::new()),
            cursor: QueueMutex::new(None),
        };
        if enabled {
            // One startup inventory restores due work. Normal ticks inspect only
            // retained queue entries instead of scanning every stored key.
            for key in keystore.list_keys().await.map_err(|e| e.to_string())? {
                if let Some(schedule) = &key.rotation_schedule {
                    scheduler.track(key.id.as_str(), schedule);
                }
            }
        }
        Ok(scheduler)
    }

    fn track(&self, key_id: &str, schedule: &ScheduledRotation) {
        if !self.enabled {
            return;
        }
        let mut pending = self.pending.lock().unwrap();
        if matches!(schedule.status, ScheduledRotationStatus::Pending) {
            if pending
                .get(key_id)
                .is_none_or(|previous| previous.scheduled_revision <= schedule.scheduled_revision)
            {
                pending.insert(
                    key_id.to_owned(),
                    Queued {
                        operation_id: schedule.operation_id.clone(),
                        scheduled_revision: schedule.scheduled_revision,
                        rotate_at: schedule.due_at(),
                    },
                );
            }
        } else if pending.get(key_id).is_some_and(|previous| {
            previous.operation_id == schedule.operation_id
                && previous.scheduled_revision == schedule.scheduled_revision
        }) {
            pending.remove(key_id);
        }
    }

    fn remove(&self, key_id: &str, operation_id: &str, scheduled_revision: u64) {
        let mut pending = self.pending.lock().unwrap();
        if pending.get(key_id).is_some_and(|previous| {
            previous.operation_id == operation_id
                && previous.scheduled_revision == scheduled_revision
        }) {
            pending.remove(key_id);
        }
    }

    fn due(&self, now: jiff::Timestamp) -> Vec<(String, String, u64)> {
        if !self.enabled {
            return Vec::new();
        }
        let pending = self.pending.lock().unwrap();
        let mut cursor = self.cursor.lock().unwrap();
        // Continue after the last selected key, then wrap. Persistently unavailable
        // keys keep their jobs but cannot monopolize every subsequent batch.
        let selected: Vec<_> = pending
            .iter()
            .filter(|(id, _)| cursor.as_ref().is_none_or(|last| *id > last))
            .chain(
                pending
                    .iter()
                    .filter(|(id, _)| cursor.as_ref().is_some_and(|last| *id <= last)),
            )
            .filter(|(_, entry)| entry.rotate_at <= now)
            .take(MAX_DUE_PER_TICK)
            .map(|(key_id, entry)| {
                (
                    key_id.clone(),
                    entry.operation_id.clone(),
                    entry.scheduled_revision,
                )
            })
            .collect();
        if let Some((last, _, _)) = selected.last() {
            *cursor = Some(last.clone());
        }
        selected
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScheduleRequest {
    operation_id: String,
    expected_revision: u64,
    rotate_at: jiff::Timestamp,
    #[serde(default)]
    period_seconds: Option<u64>,
}

fn failure(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"error":message}))).into_response()
}

fn current_context(
    snapshot: &ApiKeyStore,
    key_id: &str,
    scope: Scope,
) -> Result<AuthContext, Response> {
    let entry = snapshot
        .keys
        .iter()
        .find(|entry| entry.id == key_id && entry.usable_at(jiff::Timestamp::now()))
        .ok_or_else(|| failure(StatusCode::UNAUTHORIZED, "credential inactive"))?;
    if !has_scope(&entry.scopes, &scope) {
        return Err(failure(StatusCode::FORBIDDEN, "insufficient scope"));
    }
    Ok(AuthContext {
        validity: entry.validity,
        key_id: entry.id.clone(),
        key_name: entry.name.clone(),
        scopes: entry.scopes.clone(),
        allowed_domains: entry.allowed_domains.clone(),
    })
}

async fn access(
    state: &Shared,
    auth: &AuthContext,
    key_id: &str,
    management: bool,
) -> Result<KeyId, Response> {
    if key_id.len() != 32
        || !key_id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(failure(StatusCode::NOT_FOUND, "key unavailable"));
    }
    let id = KeyId::new(key_id);
    authorize_domain_access(state, auth, Operation::ReadKey, Some(&id))
        .await
        .map_err(|response| {
            if response.status().is_server_error() {
                response
            } else {
                failure(StatusCode::NOT_FOUND, "key unavailable")
            }
        })?;
    if management {
        let domain = authorize_domain_access(state, auth, Operation::RotateKey, Some(&id))
            .await?
            .map(|domain| domain.to_string());
        state
            .enforcer
            .read()
            .await
            .authorize_api_request(key_id, domain.as_deref(), ROUTE, "POST")
            .map_err(|_| failure(StatusCode::FORBIDDEN, "key management denied"))?;
    }
    Ok(id)
}

async fn request_access(
    state: &Shared,
    previous: &AuthContext,
    key_id: &str,
    management: bool,
) -> Result<(KeyId, AuthContext), Response> {
    if !state.rotation_scheduler.enabled {
        return Err(failure(
            StatusCode::NOT_FOUND,
            "scheduled rotation disabled",
        ));
    }
    let snapshot =
        ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(state))
            .await
            .map_err(|status| failure(status, "credential authority unavailable"))?;
    let current = current_context(
        &snapshot,
        &previous.key_id,
        if management {
            Scope::Manage
        } else {
            Scope::Read
        },
    )?;
    Ok((access(state, &current, key_id, management).await?, current))
}

pub(super) async fn get(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key_id): Path<String>,
) -> Response {
    let (id, _) = match request_access(&state, &auth, &key_id, false).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    match state.keystore.scheduled_rotation(&id).await {
        Ok(schedule) => {
            Json(serde_json::json!({"key_id":key_id,"schedule":schedule})).into_response()
        }
        Err(KeystoreError::KeyNotFound(_)) => failure(StatusCode::NOT_FOUND, "key unavailable"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "schedule unavailable"),
    }
}

pub(super) async fn create(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key_id): Path<String>,
    request: Result<Json<ScheduleRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let (id, current) = match request_access(&state, &auth, &key_id, true).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Json(request) = match request {
        Ok(value) => value,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid rotation schedule"),
    };
    match state
        .keystore
        .schedule_rotation_with_period(
            &id,
            &request.operation_id,
            request.expected_revision,
            request.rotate_at,
            &current.key_id,
            request.period_seconds,
        )
        .await
    {
        Ok(schedule) => {
            state.rotation_scheduler.track(&key_id, &schedule);
            Json(serde_json::json!({"key_id":key_id,"schedule":schedule})).into_response()
        }
        Err(error) => {
            // A storage error can follow durable publication. Reread when possible;
            // exact retries and startup inventory also recover that pending work.
            if let Ok(Some(schedule)) = state.keystore.scheduled_rotation(&id).await {
                state.rotation_scheduler.track(&key_id, &schedule);
            }
            match error {
                KeystoreError::KeyNotFound(_) => failure(StatusCode::NOT_FOUND, "key unavailable"),
                KeystoreError::PolicyViolation(_) | KeystoreError::NotActive(_) => {
                    failure(StatusCode::CONFLICT, "rotation schedule rejected")
                }
                _ => failure(StatusCode::SERVICE_UNAVAILABLE, "schedule unavailable"),
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CancelRequest {
    operation_id: String,
    scheduled_revision: u64,
}

pub(super) async fn cancel(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(key): Path<String>,
    request: Result<Json<CancelRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let (id, current) = match request_access(&state, &auth, &key, true).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let Ok(Json(request)) = request else {
        return failure(StatusCode::BAD_REQUEST, "invalid cancellation request");
    };
    match state
        .keystore
        .cancel_scheduled_rotation(
            &id,
            &request.operation_id,
            request.scheduled_revision,
            &current.key_id,
        )
        .await
    {
        Ok(schedule) => {
            state.rotation_scheduler.track(&key, &schedule);
            Json(serde_json::json!({"key_id":key,"schedule":schedule})).into_response()
        }
        Err(KeystoreError::KeyNotFound(_)) => failure(StatusCode::NOT_FOUND, "key unavailable"),
        Err(KeystoreError::PolicyViolation(_)) => {
            failure(StatusCode::CONFLICT, "schedule cancellation rejected")
        }
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "schedule unavailable"),
    }
}

async fn process_due(state: &Shared) {
    if !state.rotation_scheduler.enabled {
        return;
    }
    for (key_id, queued_operation, queued_revision) in
        state.rotation_scheduler.due(jiff::Timestamp::now())
    {
        if state.keystore.audit_health().is_err() || !history_available(state).await {
            return;
        }
        let id = KeyId::new(&key_id);
        let schedule = match state.keystore.scheduled_rotation(&id).await {
            Ok(Some(schedule)) => schedule,
            Ok(None) => {
                state
                    .rotation_scheduler
                    .remove(&key_id, &queued_operation, queued_revision);
                continue;
            }
            Err(KeystoreError::KeyNotFound(_)) => {
                state
                    .rotation_scheduler
                    .remove(&key_id, &queued_operation, queued_revision);
                continue;
            }
            Err(_) => continue,
        };
        if schedule.operation_id != queued_operation
            || schedule.scheduled_revision != queued_revision
            || !matches!(schedule.status, ScheduledRotationStatus::Pending)
            || schedule.due_at() > jiff::Timestamp::now()
        {
            state.rotation_scheduler.track(&key_id, &schedule);
            continue;
        }
        // IO failure leaves the pending schedule intact. A missing/inactive issuer
        // or a current policy denial is a terminal authorization result.
        let snapshot =
            match ApiKeyStore::snapshot(state.api_keys_path.clone(), credential_revocations(state))
                .await
            {
                Ok(snapshot) => snapshot,
                Err(_) => continue,
            };
        let allowed = match current_context(&snapshot, &schedule.issuer_key_id, Scope::Manage) {
            Ok(current) => access(state, &current, &key_id, true).await.map(|_| ()),
            Err(response) => Err(response),
        };
        let result = match allowed {
            Err(response) if response.status().is_server_error() => continue,
            Err(_) => {
                state
                    .keystore
                    .block_scheduled_rotation(
                        &id,
                        &schedule.operation_id,
                        schedule.scheduled_revision,
                        "issuer authorization denied",
                    )
                    .await
            }
            Ok(()) => match state
                .keystore
                .run_scheduled_rotation(
                    &id,
                    &schedule.operation_id,
                    schedule.scheduled_revision,
                    jiff::Timestamp::now(),
                )
                .await
            {
                Ok(schedule) => Ok(schedule),
                Err(error) => Err(error.0),
            },
        };
        match result {
            Ok(result) => state.rotation_scheduler.track(&key_id, &result),
            Err(_) => {
                tracing::warn!(key_id=%key_id,"scheduled rotation will retry after an unavailable operation")
            }
        }
    }
}

pub(super) fn start(state: &Shared) {
    if !state.rotation_scheduler.enabled {
        return;
    }
    let owner = Arc::downgrade(state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let Some(state) = owner.upgrade() else { break };
            process_due(&state).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scheduler(enabled: bool) -> Scheduler {
        Scheduler {
            enabled,
            pending: QueueMutex::new(BTreeMap::new()),
            cursor: QueueMutex::new(None),
        }
    }

    fn schedule(
        operation_id: &str,
        revision: u64,
        status: ScheduledRotationStatus,
    ) -> ScheduledRotation {
        ScheduledRotation {
            operation_id: operation_id.into(),
            issuer_key_id: "issuer".into(),
            expected_revision: revision - 1,
            scheduled_revision: revision,
            rotate_at: jiff::Timestamp::from_second(100).unwrap(),
            expected_activation: None,
            status,
            result_version: None,
            result_revision: None,
            failure: None,
            recurrence: None,
        }
    }

    #[test]
    fn stale_terminal_cleanup_preserves_reused_operation_id_at_newer_revision() {
        let scheduler = scheduler(true);
        scheduler.track(
            "key",
            &schedule("operation", 3, ScheduledRotationStatus::Pending),
        );
        scheduler.track(
            "key",
            &schedule("operation", 1, ScheduledRotationStatus::Completed),
        );
        scheduler.remove("key", "operation", 1);
        scheduler.track(
            "key",
            &schedule("operation", 1, ScheduledRotationStatus::Pending),
        );
        let due = scheduler.due(jiff::Timestamp::from_second(101).unwrap());
        assert_eq!(due, vec![("key".into(), "operation".into(), 3)]);
    }

    #[test]
    fn retrying_first_batch_cannot_starve_other_due_keys() {
        let scheduler = scheduler(true);
        for number in 0..130 {
            scheduler.track(
                &format!("{number:032x}"),
                &schedule(&format!("op-{number}"), 1, ScheduledRotationStatus::Pending),
            );
        }
        let now = jiff::Timestamp::from_second(101).unwrap();
        let mut selected = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let due = scheduler.due(now);
            assert_eq!(due.len(), MAX_DUE_PER_TICK);
            selected.extend(due.into_iter().map(|(key, _, _)| key));
        }
        assert_eq!(
            selected.len(),
            130,
            "all pending jobs must be selected even while every earlier job retries"
        );
    }

    #[test]
    fn disabled_scheduler_does_not_dispatch_restored_pending_jobs() {
        let scheduler = scheduler(false);
        scheduler.track(
            "key",
            &schedule("operation", 1, ScheduledRotationStatus::Pending),
        );
        scheduler.pending.lock().unwrap().insert(
            "restored".into(),
            Queued {
                operation_id: "restored-operation".into(),
                scheduled_revision: 1,
                rotate_at: jiff::Timestamp::from_second(100).unwrap(),
            },
        );
        assert!(scheduler
            .due(jiff::Timestamp::from_second(101).unwrap())
            .is_empty());
    }
    #[test]
    fn recurring_queue_uses_the_persisted_next_deadline() {
        let scheduler = scheduler(true);
        let mut job = schedule("recurring", 1, ScheduledRotationStatus::Pending);
        job.recurrence = Some(citadel_keystore::RotationRecurrence {
            period_seconds: 10,
            next_rotate_at: jiff::Timestamp::from_second(110).unwrap(),
            expected_revision: 2,
            completed_rotations: 1,
        });
        scheduler.track("key", &job);
        assert!(scheduler
            .due(jiff::Timestamp::from_second(109).unwrap())
            .is_empty());
        assert_eq!(
            scheduler.due(jiff::Timestamp::from_second(110).unwrap()),
            vec![("key".into(), "recurring".into(), 1)]
        );
        job.status = ScheduledRotationStatus::Cancelled;
        scheduler.track("key", &job);
        assert!(scheduler
            .due(jiff::Timestamp::from_second(120).unwrap())
            .is_empty());
    }
}
