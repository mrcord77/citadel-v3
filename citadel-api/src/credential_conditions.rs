//! Immutable time conditions for qualified domain-scoped record and raw GCM credentials.
use super::{ApiKeyEntry, Scope};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ValidityWindow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl ValidityWindow {
    pub fn is_unbounded(&self) -> bool {
        self.not_before.is_none() && self.expires_at.is_none()
    }

    pub fn is_well_formed(&self) -> bool {
        match (self.not_before, self.expires_at) {
            (Some(start), Some(end)) => start < end,
            _ => true,
        }
    }

    pub fn allows(&self, now: Timestamp) -> bool {
        self.is_well_formed()
            && self.not_before.is_none_or(|start| start <= now)
            && self.expires_at.is_none_or(|end| now < end)
    }

    #[cfg(feature = "workload-tokens")]
    pub fn cap_expiry(&mut self, end: Timestamp) {
        self.expires_at = Some(self.expires_at.map_or(end, |current| current.min(end)));
    }
}

impl ApiKeyEntry {
    pub fn usable_at(&self, now: Timestamp) -> bool {
        self.active && self.validity.allows(now)
    }

    pub fn conditions_supported(&self) -> bool {
        self.validity.is_well_formed()
            && (self.validity.is_unbounded()
                || (self
                    .allowed_domains
                    .as_ref()
                    .is_some_and(|domains| !domains.is_empty())
                    && !self.scopes.is_empty()
                    && self.scopes.iter().all(|scope| {
                        matches!(
                            scope,
                            Scope::RecordRead
                                | Scope::RecordWrite
                                | Scope::DataEncrypt
                                | Scope::DataDecrypt
                        )
                    })))
    }

    /// Bind immutable conditions to the actual credential hash and access scope.
    /// Name, last-use metadata and permanent revocation may change independently.
    pub fn conditional_policy_digest(&self) -> Result<Option<String>, serde_json::Error> {
        if self.validity.is_unbounded() {
            return Ok(None);
        }
        let bytes = serde_json::to_vec(&(
            "citadel-conditional-credential-v1",
            &self.id,
            &self.key_hash,
            &self.scopes,
            &self.allowed_domains,
            self.validity,
        ))?;
        Ok(Some(hex::encode(Sha256::digest(bytes))))
    }
}

/// Carry external conditions to the keystore's capability check. Signed access
/// tokens only affect this in-memory request context.
pub(super) fn bound_context(
    auth: &super::AuthContext,
    context: citadel_core::AuthorizedContext,
) -> citadel_core::AuthorizedContext {
    let end_milliseconds = |time: Timestamp| u64::try_from(time.as_millisecond()).unwrap_or(0);
    let start_milliseconds = |time: Timestamp| {
        let floor = time.as_millisecond();
        let rounded = if Timestamp::from_millisecond(floor).is_ok_and(|value| value < time) {
            floor.saturating_add(1)
        } else {
            floor
        };
        u64::try_from(rounded).unwrap_or(0)
    };
    // Capability boundaries are milliseconds. Round conservatively so fractional
    // timestamps cannot open a window early or extend its expiry.
    context.restrict_time_window(
        auth.validity.not_before.map(start_milliseconds),
        auth.validity.expires_at.map(end_milliseconds),
    )
}
#[cfg(test)]
mod tests {
    use super::super::ApiKeyStore;
    use super::*;

    fn entry() -> ApiKeyEntry {
        ApiKeyEntry {
            id: "ck_0123456789abcdef".into(),
            name: "reader".into(),
            key_hash: "ab".repeat(32),
            scopes: vec![Scope::RecordRead],
            created_at: "2026-12-10T00:00:00Z".into(),
            active: true,
            last_used: None,
            allowed_domains: Some(vec!["01".repeat(16)]),
            validity: ValidityWindow::default(),
        }
    }

    #[test]
    fn exact_time_boundaries_and_invalid_windows_deny() {
        let now: Timestamp = "2026-12-10T00:00:00Z".parse().unwrap();
        let later = now + jiff::SignedDuration::from_secs(60);
        let window = ValidityWindow {
            not_before: Some(now),
            expires_at: Some(later),
        };
        assert!(!window.allows(now - jiff::SignedDuration::from_nanos(1)));
        assert!(window.allows(now));
        assert!(window.allows(later - jiff::SignedDuration::from_nanos(1)));
        assert!(!window.allows(later));
        assert!(!ValidityWindow {
            not_before: Some(later),
            expires_at: Some(now)
        }
        .allows(now));
        assert!(!ValidityWindow {
            not_before: Some(now),
            expires_at: Some(now)
        }
        .is_well_formed());
    }

    #[test]
    fn conditional_credentials_require_record_scope_and_bind_hash_domain_and_window() {
        let mut restricted = entry();
        assert!(restricted.conditions_supported());
        assert!(restricted.conditional_policy_digest().unwrap().is_none());
        restricted.validity.expires_at = Some("2026-12-11T00:00:00Z".parse().unwrap());
        let expected = restricted.conditional_policy_digest().unwrap().unwrap();
        assert!(restricted.conditions_supported());
        let mut altered = restricted.clone();
        altered.scopes.push(Scope::Manage);
        assert!(!altered.conditions_supported());
        assert_ne!(
            altered.conditional_policy_digest().unwrap().unwrap(),
            expected
        );
        altered = restricted.clone();
        altered.allowed_domains = Some(vec!["02".repeat(16)]);
        assert_ne!(
            altered.conditional_policy_digest().unwrap().unwrap(),
            expected
        );
        altered = restricted.clone();
        altered.key_hash = "cd".repeat(32);
        assert_ne!(
            altered.conditional_policy_digest().unwrap().unwrap(),
            expected
        );
        altered = restricted;
        altered.validity.expires_at = Some("2026-12-12T00:00:00Z".parse().unwrap());
        assert_ne!(
            altered.conditional_policy_digest().unwrap().unwrap(),
            expected
        );
    }

    #[test]
    fn legacy_credentials_remain_compatible_and_conditions_without_authority_deny() {
        let mut legacy = entry();
        let encoded = serde_json::to_value(&legacy).unwrap();
        assert!(encoded.get("validity").is_none());
        let decoded: ApiKeyEntry = serde_json::from_value(encoded).unwrap();
        assert!(decoded.validity.is_unbounded());
        let directory = std::env::temp_dir().join(format!(
            "citadel-condition-{}",
            super::super::generate_key_id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let file = directory.join("credentials.json");
        legacy.validity.expires_at =
            Some(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(60));
        ApiKeyStore { keys: vec![legacy] }
            .save(file.to_str().unwrap())
            .unwrap();
        let effective = ApiKeyStore::read_effective(file.to_str().unwrap(), &None).unwrap();
        assert!(!effective.keys[0].active);
        assert!(effective.authenticate(&[0xab; 32]).is_none());
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
/// Recheck restricted identities after request-body collection. This captures
/// revocation and credential-store availability at record-operation admission.
pub(super) async fn recheck_request(
    state: &super::Shared,
    auth: &super::AuthContext,
) -> Result<(), axum::http::StatusCode> {
    use axum::http::StatusCode;
    if auth.validity.is_unbounded() {
        return Ok(());
    }
    let snapshot = super::ApiKeyStore::snapshot(
        state.api_keys_path.clone(),
        super::credential_revocations(state),
    )
    .await?;
    let entry = snapshot
        .keys
        .iter()
        .find(|entry| entry.id == auth.key_id && entry.usable_at(Timestamp::now()))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if entry.allowed_domains != auth.allowed_domains
        || auth
            .scopes
            .iter()
            .any(|scope| !entry.scopes.contains(scope))
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}
/// Conditional credentials qualify native record and raw GCM boundaries.
/// Optional provider routes need their own execution-deadline contract.
pub(super) fn supports_path(path: &str, method: &str) -> bool {
    if method != "POST" {
        return false;
    }
    if super::permission_inspection::is_request(path, method) {
        return true;
    }
    let segments: Vec<_> = path.split('/').collect();
    matches!(
        segments.as_slice(),
        ["", "api", "v1", "keys", _, "records", _, "encrypt"]
            | ["", "api", "v1", "records", _, "decrypt" | "migrate"]
            | [
                "",
                "api",
                "v2",
                "kms",
                "keys",
                _,
                "raw-encrypt" | "raw-decrypt"
            ]
    )
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn conditional_record_routes_exclude_provider_and_management_paths() {
        for path in [
            "/api/v1/keys/key/records/invoice/encrypt",
            "/api/v1/records/invoice/decrypt",
            "/api/v1/records/invoice/migrate",
        ] {
            assert!(supports_path(path, "POST"));
            assert!(!supports_path(path, "GET"));
        }
        for path in [
            "/api/v2/keys/key/records/invoice/encrypt",
            "/api/v2/records/invoice/decrypt",
            "/api/auth/keys",
            "/api/decrypt",
            "/api/v2/kms/keys/key/asymmetric-decrypt",
            "/api/v1/records/invoice/migrate/prepare",
        ] {
            assert!(!supports_path(path, "POST"));
        }
    }
}
