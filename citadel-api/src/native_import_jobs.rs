//! File-catalog native AES import controller. No customer-provided custody records.
use super::*;
use citadel_keystore::keystore::native_import::{ImportRecipient, ImportScope};

const ROUTE: &str = "/api/v2/kms/tenants/:tenant/projects/:project/locations/:location/key-rings/:ring/native-import-jobs/:operation";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Intent {
    name: String,
    expires_unix: i64,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Reserved,
    Prepared,
    Staged,
    Publishing,
    Completed,
    Cancelled,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Job {
    pub(super) scope: ImportScope,
    pub(super) ring: String,
    intent: Intent,
    phase: Phase,
    recipient: Option<ImportRecipient>,
    packet_sha256: Option<String>,
}

fn unavailable() -> Response {
    failure(StatusCode::SERVICE_UNAVAILABLE, "native import unavailable")
}
fn conflict() -> Response {
    failure(
        StatusCode::CONFLICT,
        "native import intent or state conflict",
    )
}

pub(super) fn validate(catalog: &Catalog) -> Result<(), String> {
    if catalog.imports.len() > MAX_RESOURCES
        || (!catalog.imports.is_empty() && catalog.schema_version < 5)
    {
        return Err("invalid native import catalog".into());
    }
    let mut ids: BTreeSet<&str> = catalog
        .creations
        .values()
        .map(|v| v.key_id.as_str())
        .chain(catalog.handles.values().map(|v| v.key_id.as_str()))
        .collect();
    for (name, job) in &catalog.imports {
        let prefix = format!("{}/native-import-jobs/", job.ring);
        let ring =
            target(&format!("{PREFIX}{}", job.ring), false).map_err(|_| "invalid import ring")?;
        if ring.kind != "key-rings"
            || ring.tenant != job.scope.domain_id
            || !name.strip_prefix(&prefix).is_some_and(identifier)
            || ![
                &job.scope.job_id,
                &job.scope.key_id,
                &job.scope.parent_id,
                &job.scope.domain_id,
            ]
            .into_iter()
            .all(|id| native_key_id(id))
            || job.scope.issuer_id.is_empty()
            || job.scope.issuer_id.len() > 128
            || job.intent.name.is_empty()
            || job.intent.name.len() > 256
            || !ids.insert(&job.scope.key_id)
            || !ids.insert(&job.scope.job_id)
            || job.recipient.as_ref().is_some_and(|r| {
                r.scope() != &job.scope
                    || r.expires_unix() != job.intent.expires_unix
                    || r.is_cancelled() != (job.phase == Phase::Cancelled)
            })
            || (job.phase == Phase::Reserved && job.recipient.is_some())
            || (job.phase == Phase::Prepared
                && job
                    .recipient
                    .as_ref()
                    .is_some_and(ImportRecipient::is_staged))
            || (matches!(
                job.phase,
                Phase::Prepared | Phase::Staged | Phase::Publishing | Phase::Completed
            ) && job.recipient.is_none())
            || (matches!(
                job.phase,
                Phase::Staged | Phase::Publishing | Phase::Completed
            ) && (job.packet_sha256.is_none()
                || !job
                    .recipient
                    .as_ref()
                    .is_some_and(ImportRecipient::is_staged)))
        {
            return Err("invalid native import reservation".into());
        }
    }
    Ok(())
}

async fn access(
    state: &Shared,
    auth: &AuthContext,
    path: provisioning::HandlePath,
) -> Result<(String, provisioning::TargetHandle), Response> {
    let current = authorize(state, auth, Some(&path.0), Scope::Manage).await?;
    if !auth.validity.allows(jiff::Timestamp::now()) {
        return Err(failure(
            StatusCode::UNAUTHORIZED,
            "request identity expired",
        ));
    }
    let operation = path.4.clone();
    let target = provisioning::authorized(state, &current, path).await?;
    authorize_domain_access(
        state,
        &current,
        super::super::Operation::CreateSymmetricKey,
        Some(&target.parent),
    )
    .await?;
    let name = format!("{}/native-import-jobs/{operation}", target.ring);
    super::super::resource_policy::check_named(state, &current, std::slice::from_ref(&name))?;
    let catalog = state.collections.catalog.lock().await;
    if !catalog.resources.contains_key(&target.ring) {
        return Err(failure(StatusCode::NOT_FOUND, "import ring unavailable"));
    }
    Ok((name, target))
}

async fn load(
    state: &Shared,
    auth: &AuthContext,
    name: &str,
    target: &provisioning::TargetHandle,
) -> Result<Job, Response> {
    let catalog = state.collections.catalog.lock().await;
    if state.collections.unavailable.load(Ordering::SeqCst) {
        return Err(unavailable());
    }
    let job = catalog
        .imports
        .get(name)
        .ok_or_else(|| failure(StatusCode::NOT_FOUND, "native import job unavailable"))?;
    if job.scope.issuer_id != auth.key_id {
        return Err(failure(StatusCode::FORBIDDEN, "native import owner denied"));
    }
    if job.ring != target.ring
        || job.scope.domain_id != target.tenant
        || job.scope.parent_id != target.parent.as_str()
    {
        return Err(conflict());
    }
    Ok(job.clone())
}

// creation_lock serializes all job writers. Commit merges into the latest catalog
// and never holds the catalog lock across authorization or native async calls.
async fn save(state: &Shared, name: &str, job: Job) -> Result<(), Response> {
    #[cfg(all(test, target_os = "linux"))]
    if job.phase == Phase::Completed {
        crate::integration::native_import_process_barrier("native-write");
    }
    #[cfg(all(test, target_os = "linux"))]
    let rehearsal_phase = serde_json::to_value(job.phase).unwrap();
    let mut catalog = state.collections.catalog.lock().await;
    if state.collections.unavailable.load(Ordering::SeqCst) {
        return Err(unavailable());
    }
    let mut next = catalog.clone();
    next.schema_version = next.schema_version.max(5);
    next.imports.insert(name.into(), job);
    validate_catalog(&next).map_err(|_| unavailable())?;
    *catalog = state.collections.commit(next)?;
    #[cfg(all(test, target_os = "linux"))]
    crate::integration::native_import_process_barrier(rehearsal_phase.as_str().unwrap());
    Ok(())
}

async fn view(state: &Shared, job: &Job) -> Result<Response, Response> {
    let result = if job.phase == Phase::Completed {
        let id = state
            .keystore
            .verify_native_import(
                job.recipient.as_ref().ok_or_else(unavailable)?,
                &job.scope,
                &job.intent.name,
            )
            .await
            .map_err(|_| unavailable())?;
        Some(serde_json::json!({"key_id":id.to_string(),"version":1}))
    } else {
        None
    };
    let expired = jiff::Timestamp::now().as_second() >= job.intent.expires_unix;
    let descriptor = if job.phase == Phase::Prepared && !expired {
        Some(
            serde_json::from_slice::<serde_json::Value>(
                job.recipient.as_ref().ok_or_else(unavailable)?.descriptor(),
            )
            .map_err(|_| unavailable())?,
        )
    } else {
        None
    };
    Ok(Json(serde_json::json!({"job_id":job.scope.job_id,"phase":job.phase,"expired":expired,
        "cancellation_supported":matches!(job.phase,Phase::Reserved|Phase::Prepared|Phase::Staged),
        "descriptor":descriptor,"descriptor_sha256":job.recipient.as_ref().map(|r| hex::encode(sha2::Sha256::digest(r.descriptor()))),
        "descriptor_utf8":job.recipient.as_ref().filter(|_| descriptor.is_some()).map(|r| String::from_utf8_lossy(r.descriptor()).to_string()),"result":result})).into_response())
}

async fn create(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<provisioning::HandlePath>,
    Json(intent): Json<Intent>,
) -> Response {
    let result = async {
        if intent.name.is_empty() || intent.name.len() > 256 {
            return Err(failure(StatusCode::BAD_REQUEST, "invalid import name"));
        }
        let _writer = state.collections.creation_lock.lock().await;
        let (name, target) = access(&state, &auth, path.clone()).await?;
        let exists = state
            .collections
            .catalog
            .lock()
            .await
            .imports
            .contains_key(&name);
        let mut job = if exists {
            load(&state, &auth, &name, &target).await?
        } else {
            let now = jiff::Timestamp::now().as_second();
            if intent.expires_unix <= now || intent.expires_unix > now.saturating_add(604800) {
                return Err(failure(StatusCode::BAD_REQUEST, "invalid import expiry"));
            }
            let job = Job {
                scope: ImportScope {
                    job_id: KeyId::generate().to_string(),
                    key_id: KeyId::generate().to_string(),
                    parent_id: target.parent.to_string(),
                    domain_id: target.tenant.clone(),
                    issuer_id: auth.key_id.clone(),
                },
                ring: target.ring.clone(),
                intent: intent.clone(),
                phase: Phase::Reserved,
                recipient: None,
                packet_sha256: None,
            };
            save(&state, &name, job.clone()).await?;
            job
        };
        if job.intent != intent {
            return Err(conflict());
        }
        if job.phase == Phase::Reserved {
            let recipient = state
                .keystore
                .prepare_native_aes_import(job.scope.clone(), intent.expires_unix)
                .await
                .map_err(|_| unavailable())?;
            job.recipient = Some(recipient);
            job.phase = Phase::Prepared;
            // Persist generated recipient before any further await. Retention
            // failure retries this exact credential, not another RSA keypair.
            save(&state, &name, job.clone()).await?;
        }
        if job.phase == Phase::Prepared {
            state
                .keystore
                .retain_native_import(job.recipient.as_ref().ok_or_else(unavailable)?)
                .await
                .map_err(|_| unavailable())?;
        }
        access(&state, &auth, path).await?;
        view(&state, &job).await
    }
    .await;
    result.unwrap_or_else(|r| r)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    packet: serde_json::Value,
}

async fn submit(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<provisioning::HandlePath>,
    Json(body): Json<Submit>,
) -> Response {
    let result = async {
        let packet = serde_json::to_vec(&body.packet).map_err(|_| conflict())?;
        if packet.len() > 2048 {
            return Err(failure(StatusCode::BAD_REQUEST, "import packet too large"));
        }
        let digest = hex::encode(sha2::Sha256::digest(&packet));
        let _writer = state.collections.creation_lock.lock().await;
        let (name, target) = access(&state, &auth, path.clone()).await?;
        let mut job = load(&state, &auth, &name, &target).await?;
        if job.packet_sha256.as_ref().is_some_and(|d| d != &digest) {
            return Err(conflict());
        }
        if job.phase == Phase::Completed {
            return view(&state, &job).await;
        }
        if job.phase == Phase::Cancelled
            || jiff::Timestamp::now().as_second() >= job.intent.expires_unix
        {
            return Err(conflict());
        }
        if job.phase == Phase::Prepared {
            let recipient = job.recipient.as_mut().ok_or_else(unavailable)?;
            state
                .keystore
                .retain_native_import(recipient)
                .await
                .map_err(|_| unavailable())?;
            state
                .keystore
                .stage_native_aes_import(recipient, &job.scope, &packet)
                .await
                .map_err(|_| conflict())?;
            job.packet_sha256 = Some(digest);
            job.phase = Phase::Staged;
            save(&state, &name, job.clone()).await?;
        }
        if !matches!(job.phase, Phase::Staged | Phase::Publishing) {
            return Err(conflict());
        }
        access(&state, &auth, path.clone()).await?;
        state
            .keystore
            .retain_native_import(job.recipient.as_ref().ok_or_else(unavailable)?)
            .await
            .map_err(|_| unavailable())?;
        if job.phase == Phase::Staged {
            job.phase = Phase::Publishing;
            save(&state, &name, job.clone()).await?;
        }
        let id = state
            .keystore
            .publish_native_import(
                job.recipient.as_ref().ok_or_else(unavailable)?,
                &job.scope,
                &job.intent.name,
            )
            .await
            .map_err(|_| unavailable())?;
        access(&state, &auth, path).await?;
        job.phase = Phase::Completed;
        save(&state, &name, job.clone()).await?;
        state
            .enforcer
            .write()
            .await
            .register_key(id.to_string(), Some(job.scope.domain_id.clone()));
        view(&state, &job).await
    }
    .await;
    result.unwrap_or_else(|r| r)
}

async fn status(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<provisioning::HandlePath>,
) -> Response {
    let result = async {
        let _writer = state.collections.creation_lock.lock().await;
        let (name, target) = access(&state, &auth, path).await?;
        let job = load(&state, &auth, &name, &target).await?;
        if job.phase == Phase::Prepared {
            state
                .keystore
                .retain_native_import(job.recipient.as_ref().ok_or_else(unavailable)?)
                .await
                .map_err(|_| unavailable())?;
        }
        view(&state, &job).await
    }
    .await;
    result.unwrap_or_else(|r| r)
}

async fn cancel(
    State(state): State<Shared>,
    Extension(auth): Extension<AuthContext>,
    Path(path): Path<provisioning::HandlePath>,
) -> Response {
    let result = async {
        let _writer = state.collections.creation_lock.lock().await;
        let (name, target) = access(&state, &auth, path).await?;
        let mut job = load(&state, &auth, &name, &target).await?;
        if matches!(job.phase, Phase::Publishing | Phase::Completed) {
            return Err(conflict());
        }
        if let Some(recipient) = job.recipient.as_mut() {
            recipient.cancel(&job.scope).map_err(|_| conflict())?;
        }
        job.phase = Phase::Cancelled;
        save(&state, &name, job.clone()).await?;
        view(&state, &job).await
    }
    .await;
    result.unwrap_or_else(|r| r)
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(ROUTE, get(status).post(create).delete(cancel))
        .route(&format!("{ROUTE}/submit"), axum::routing::post(submit))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_import_catalog_legacy_and_durable_phase_validation() {
        let mut catalog: Catalog = serde_json::from_value(serde_json::json!({
            "schema_version":4,"resources":{},"handles":{},"creations":{}
        }))
        .unwrap();
        assert!(validate_catalog(&catalog).is_ok());
        let domain = "11".repeat(16);
        let ring = format!("tenants/{domain}/projects/p/locations/l/key-rings/r");
        let name = format!("{ring}/native-import-jobs/op");
        let job = Job {
            scope: ImportScope {
                job_id: "22".repeat(16),
                key_id: "33".repeat(16),
                parent_id: "44".repeat(16),
                domain_id: domain,
                issuer_id: "ck_bootstrap".into(),
            },
            ring,
            intent: Intent {
                name: "invoice".into(),
                expires_unix: 2000,
            },
            phase: Phase::Reserved,
            recipient: None,
            packet_sha256: None,
        };
        catalog.imports.insert(name.clone(), job);
        assert!(validate_catalog(&catalog).is_err()); // Never silently downgrade jobs.
        catalog.schema_version = 5;
        assert!(validate_catalog(&catalog).is_ok());
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("resource-collections.json");
        persist(&file, &serde_json::to_vec(&catalog).unwrap()).unwrap();
        let mut reopened: Catalog = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert!(validate_catalog(&reopened).is_ok());
        assert_eq!(reopened.imports[&name].scope.issuer_id, "ck_bootstrap");
        reopened.imports.get_mut(&name).unwrap().phase = Phase::Completed;
        assert!(validate_catalog(&reopened).is_err()); // No receipt without retained stage.
        reopened.imports.get_mut(&name).unwrap().phase = Phase::Cancelled;
        assert!(validate_catalog(&reopened).is_ok());
        reopened.imports.get_mut(&name).unwrap().scope.domain_id = "55".repeat(16);
        assert!(validate_catalog(&reopened).is_err());
    }
}
