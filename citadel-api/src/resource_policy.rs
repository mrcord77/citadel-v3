//! Optional, independently retained denial ceiling for the native named-resource profile.
use super::{AuthContext, KeyId, Shared};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use jiff::Timestamp;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    revision: u64,
    rules: Vec<Rule>,
    #[serde(skip)]
    digest: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    resource: String,
    principal: String,
    effect: Effect,
    #[serde(default)]
    not_before: Option<Timestamp>,
    #[serde(default)]
    expires_at: Option<Timestamp>,
}
#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Effect {
    Allow,
    Deny,
}

pub(super) struct Policy {
    path: PathBuf,
    observed: Mutex<(u64, String)>,
    checkpoint: Option<PathBuf>,
}
impl Policy {
    pub fn configured(directory: &Path) -> Result<Option<Self>, String> {
        let checkpoint = std::env::var_os("CITADEL_RESOURCE_POLICY_CHECKPOINT").map(PathBuf::from);
        let Some(path) = std::env::var_os("CITADEL_RESOURCE_POLICY_PATH") else {
            return if checkpoint.is_some() {
                Err("resource policy checkpoint requires a configured policy".into())
            } else {
                Ok(None)
            };
        };
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err("resource policy path must be absolute".into());
        }
        let actual = path
            .canonicalize()
            .map_err(|_| "resource policy unavailable")?;
        let data = directory
            .canonicalize()
            .map_err(|_| "resource store unavailable")?;
        if actual.starts_with(&data) {
            return Err("resource policy must be independently retained outside the store".into());
        }
        if let Some(checkpoint) = &checkpoint {
            if !checkpoint.is_absolute() {
                return Err("resource policy checkpoint path must be absolute".into());
            }
            let retained = checkpoint
                .canonicalize()
                .map_err(|_| "resource policy checkpoint unavailable")?;
            if checkpoint.ancestors().any(|prefix| {
                prefix
                    .canonicalize()
                    .is_ok_and(|resolved| resolved.starts_with(&data))
            }) || retained == actual
            {
                return Err(
                    "resource policy checkpoint must be independently retained outside the store"
                        .into(),
                );
            }
        }
        let policy = Self {
            path,
            observed: Mutex::new((0, String::new())),
            checkpoint,
        };
        policy.load()?;
        Ok(Some(policy))
    }
    fn load(&self) -> Result<Snapshot, String> {
        let bytes = read_policy_file(&self.path, 1024 * 1024)?;
        let mut value: Snapshot =
            serde_json::from_slice(&bytes).map_err(|_| "invalid resource policy")?;
        if value.revision == 0 || value.rules.len() > 1000 {
            return Err("invalid resource policy revision or size".into());
        }
        for rule in &value.rules {
            if !valid_resource(&rule.resource)
                || rule.principal.is_empty()
                || rule.principal.len() > 128
                || rule.principal.chars().any(char::is_control)
                || matches!((rule.not_before,rule.expires_at),(Some(a),Some(b)) if a>=b)
            {
                return Err("invalid resource policy rule".into());
            }
        }
        value.digest = hex::encode(Sha256::digest(&bytes));
        if let Some(path) = &self.checkpoint {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Checkpoint {
                revision: u64,
                sha256: String,
            }
            let checkpoint: Checkpoint = serde_json::from_slice(&read_policy_file(path, 1024)?)
                .map_err(|_| "invalid resource policy checkpoint")?;
            if checkpoint.revision != value.revision || checkpoint.sha256 != value.digest {
                return Err("resource policy does not match current operator checkpoint".into());
            }
        }

        let mut previous = self
            .observed
            .lock()
            .map_err(|_| "resource policy observation unavailable")?;
        if value.revision < previous.0
            || (value.revision == previous.0 && value.digest != previous.1)
        {
            return Err("resource policy revision rollback or mutation".into());
        }
        *previous = (value.revision, value.digest.clone());
        Ok(value)
    }
}
pub(super) fn validate_candidate(path: &Path) -> Result<serde_json::Value, String> {
    let policy = Policy {
        path: path.to_owned(),
        observed: Mutex::new((0, String::new())),
        checkpoint: None,
    };
    let snapshot = policy.load()?;
    Ok(serde_json::json!({"revision": snapshot.revision, "sha256": snapshot.digest}))
}

fn read_policy_file(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|_| "resource policy unavailable")?;
    let metadata = file.metadata().map_err(|_| "resource policy unavailable")?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err("invalid resource policy file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err("resource policy writable by another user".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "resource policy unavailable")?;
    if bytes.len() as u64 > maximum {
        return Err("resource policy exceeds byte limit".into());
    }
    Ok(bytes)
}
fn valid_resource(name: &str) -> bool {
    let parts: Vec<_> = name.split('/').collect();
    let labels = ["tenants", "projects", "locations", "key-rings", "keys"];
    let (pairs, remainder) = parts.as_chunks::<2>();
    if pairs.is_empty() || pairs.len() > labels.len() || !remainder.is_empty() {
        return false;
    }
    pairs.iter().enumerate().all(|(i, p)| {
        (p[0] == labels[i] || (i == 4 && matches!(p[0], "key-handles" | "native-import-jobs")))
            && !p[1].is_empty()
            && p[1].len() <= 128
            && p[1]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}
fn ancestor(parent: &str, child: &str) -> bool {
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}
impl Snapshot {
    fn permits(&self, principal: &str, names: &[String], now: Timestamp) -> bool {
        !self.rules.iter().any(|r| {
            r.effect == Effect::Deny
                && (r.principal == "*" || r.principal == principal)
                && r.not_before.is_none_or(|t| now >= t)
                && r.expires_at.is_none_or(|t| now < t)
                && names.iter().any(|n| ancestor(&r.resource, n))
        })
    }
}
fn unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({"error":"resource policy unavailable"})),
    )
        .into_response()
}
pub(super) fn snapshot(state: &Shared) -> Result<Option<Snapshot>, Response> {
    state
        .collections
        .policy
        .as_ref()
        .map(Policy::load)
        .transpose()
        .map_err(|_| unavailable())
}
pub(super) fn same_revision(before: Option<&Snapshot>, after: Option<&Snapshot>) -> bool {
    match (before, after) {
        (None, None) => true,
        (Some(before), Some(after)) => {
            before.revision == after.revision && before.digest == after.digest
        }
        _ => false,
    }
}
pub(super) fn allowed(
    state: &Shared,
    auth: &AuthContext,
    policy: Option<&Snapshot>,
    names: &[String],
) -> bool {
    let Some(policy) = policy else { return true };
    let allowed = policy.permits(&auth.key_id, names, Timestamp::now());
    state.keystore.record_audit_event(
        citadel_keystore::audit::AuditAction::ResourcePolicyEvaluated {
            revision: policy.revision,
            sha256: policy.digest.clone(),
            principal: auth.key_id.clone(),
            allowed,
            resources: names.to_vec(),
        },
    );
    allowed && state.keystore.audit_health().is_ok()
}
pub(super) fn check_named(
    state: &Shared,
    auth: &AuthContext,
    names: &[String],
) -> Result<(), Response> {
    let policy = snapshot(state)?;
    if !allowed(state, auth, policy.as_ref(), names) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error":"resource policy denied"})),
        )
            .into_response());
    }
    if policy.is_some() && state.keystore.audit_health().is_err() {
        return Err(unavailable());
    }
    Ok(())
}
pub(super) async fn check_key(
    state: &Shared,
    auth: &AuthContext,
    key: &KeyId,
) -> Result<(), Response> {
    if state.collections.policy.is_none() {
        return Ok(());
    }
    let names = state.collections.policy_names(&state.keystore, key).await?;
    check_named(state, auth, &names)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn publication_withholds_decrypted_result_on_policy_or_access_change() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rules.json");
        let policy = Policy {
            path: path.clone(),
            checkpoint: None,
            observed: Mutex::new((0, String::new())),
        };
        std::fs::write(&path, br#"{"revision":1,"rules":[]}"#).unwrap();
        let admitted = policy.load().unwrap();
        let publish = |authorized| {
            super::super::record_operations::publish_decrypted(
                authorized,
                Some(&admitted),
                policy.load().map(Some).map_err(|_| unavailable()),
                b"invoice-791",
            )
        };
        let check = |response: Response, success| async move {
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            if success {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(value["plaintext"], "invoice-791");
            } else {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(value["error"], "operation failed");
                assert!(value.get("plaintext").is_none());
                assert!(!value.to_string().contains("invoice-791"));
            }
        };
        check(publish(true), true).await;
        check(publish(false), false).await;
        std::fs::write(&path, br#"{"revision":2,"rules":[]}"#).unwrap();
        check(publish(true), false).await;
        std::fs::remove_file(&path).unwrap();
        check(publish(true), false).await;
    }

    #[test]
    fn publication_fence_rejects_revision_and_content_changes() {
        let before = super::Snapshot {
            revision: 1,
            rules: Vec::new(),
            digest: "first".into(),
        };
        let advanced = super::Snapshot {
            revision: 2,
            rules: Vec::new(),
            digest: "first".into(),
        };
        let mutated = super::Snapshot {
            revision: 1,
            rules: Vec::new(),
            digest: "second".into(),
        };
        assert!(super::same_revision(Some(&before), Some(&before)));
        assert!(super::same_revision(None, None));
        assert!(!super::same_revision(Some(&before), Some(&advanced)));
        assert!(!super::same_revision(Some(&before), Some(&mutated)));
        assert!(!super::same_revision(Some(&before), None));
        assert!(!super::same_revision(None, Some(&before)));
    }
    use super::*;
    fn rules() -> Snapshot {
        serde_json::from_value(serde_json::json!({"revision":1,"rules":[{"resource":"tenants/t/projects/p","principal":"alice","effect":"deny"},{"resource":"tenants/t/projects/p/locations/l/key-rings/r","principal":"alice","effect":"allow"}]})).unwrap()
    }
    #[test]
    fn ancestor_deny_wins_for_every_order_and_boundary() {
        let now = Timestamp::from_second(100).unwrap();
        let name = "tenants/t/projects/p/locations/l/key-rings/r/keys/k".to_owned();
        let mut p = rules();
        assert!(!p.permits("alice", std::slice::from_ref(&name), now));
        p.rules.reverse();
        assert!(!p.permits("alice", &[name], now));
        assert!(p.permits(
            "bob",
            &["tenants/t/projects/p/locations/l/key-rings/r".into()],
            now
        ));
        assert!(p.permits(
            "alice",
            &["tenants/t/projects/p2/locations/l/key-rings/r".into()],
            now
        ));
        assert!(p.permits(
            "alice",
            &["tenants/other/projects/p/locations/l/key-rings/r".into()],
            now
        ));
    }
    #[test]
    fn exact_time_window_and_wildcard_principal() {
        let mut p = rules();
        p.rules[0].principal = "*".into();
        p.rules[0].not_before = Some(Timestamp::from_second(100).unwrap());
        p.rules[0].expires_at = Some(Timestamp::from_second(200).unwrap());
        for (time, expected) in [(99, true), (100, false), (199, false), (200, true)] {
            assert_eq!(
                p.permits(
                    "bob",
                    &["tenants/t/projects/p".into()],
                    Timestamp::from_second(time).unwrap()
                ),
                expected
            )
        }
    }
    #[test]
    fn policy_loading_preserves_immutable_revision_and_refuses_loss() {
        let d = std::env::temp_dir().join(format!(
            "citadel-policy-{}-{}",
            std::process::id(),
            super::super::new_request_id()
        ));
        std::fs::create_dir(&d).unwrap();
        let path = d.join("policy");
        let p = Policy {
            path: path.clone(),
            observed: Mutex::new((0, String::new())),
            checkpoint: None,
        };
        let write = |revision, effect| {
            std::fs::write(&path,serde_json::to_vec(&serde_json::json!({"revision":revision,"rules":[{"resource":"tenants/t","principal":"alice","effect":effect}]})).unwrap()).unwrap()
        };
        write(1, "deny");
        assert!(p.load().is_ok());
        assert!(p.load().is_ok());
        write(1, "allow");
        assert!(p.load().is_err());
        write(2, "allow");
        assert!(p.load().is_ok());
        write(1, "deny");
        assert!(p.load().is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(p.load().is_err());
        std::fs::remove_dir(&d).unwrap();
    }
    #[test]
    fn resource_names_reject_ambiguous_prefixes() {
        for n in [
            "tenants/t",
            "tenants/t/projects/p/locations/l/key-rings/r",
            "tenants/t/projects/p/locations/l/key-rings/r/key-handles/h",
        ] {
            assert!(valid_resource(n))
        }
        for n in [
            "tenants",
            "tenants/t/",
            "tenants/t/projects/..",
            "tenants/t/key-rings/r",
            "tenants/t/projects/p/locations/l/key-rings/r/keys/k/versions/1",
        ] {
            assert!(!valid_resource(n))
        }
    }
    #[test]
    fn independently_retained_checkpoint_refuses_stale_policy_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.json");
        let checkpoint = directory.path().join("current.json");
        let old = br#"{"revision":1,"rules":[]}"#;
        let current = br#"{"revision":2,"rules":[{"resource":"tenants/t","principal":"alice","effect":"deny"}]}"#;
        std::fs::write(&path, current).unwrap();
        std::fs::write(
            &checkpoint,
            serde_json::to_vec(
                &serde_json::json!({"revision":2,"sha256":hex::encode(Sha256::digest(current))}),
            )
            .unwrap(),
        )
        .unwrap();
        let restart = || Policy {
            path: path.clone(),
            checkpoint: Some(checkpoint.clone()),
            observed: Mutex::new((0, String::new())),
        };
        assert!(restart().load().is_ok());
        std::fs::write(&path, old).unwrap();
        assert!(restart().load().is_err());
        std::fs::write(&path, current).unwrap();
        assert!(restart().load().is_ok());
        std::fs::write(&checkpoint, br#"{"revision":2,"sha256":"00"}"#).unwrap();
        assert!(restart().load().is_err());
        std::fs::remove_file(&checkpoint).unwrap();
        assert!(restart().load().is_err());
    }
}
