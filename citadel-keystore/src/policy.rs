// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Policy engine: defines when and how keys rotate, expire, and age out.

use crate::types::{KeyMetadata, KeyState, KeyType, PolicyId};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Rotation triggers
// ---------------------------------------------------------------------------

/// What causes a key to need rotation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RotationTrigger {
    /// Key has been active for longer than this duration.
    Age(Duration),
    /// Key has reached this many uses.
    UsageCount(u64),
    /// External signal (e.g., security incident, compliance requirement).
    ExternalSignal(String),
    /// Parent key was rotated — cascade to children.
    ParentRotated,
}

// ---------------------------------------------------------------------------
// Key policy
// ---------------------------------------------------------------------------

/// Policy governing key lifecycle.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyPolicy {
    /// Unique policy identifier.
    pub id: PolicyId,
    /// Human-readable name.
    pub name: String,
    /// Which key types this policy applies to.
    pub applies_to: Vec<KeyType>,
    /// Conditions that trigger rotation.
    pub rotation_triggers: Vec<RotationTrigger>,
    /// How long a ROTATED key remains decryptable.
    pub rotation_grace_period: Duration,
    /// Maximum total lifetime for an ACTIVE key (None = unlimited).
    pub max_lifetime: Option<Duration>,
    /// Maximum encryption operations (None = unlimited).
    pub max_usage_count: Option<u64>,
    /// Whether to auto-rotate when triggers fire.
    pub auto_rotate: bool,
    /// Minimum number of old versions to retain before destruction.
    pub min_versions_retained: u32,
    /// P005: Whether this policy chooses strict operation-time cryptoperiod enforcement.
    /// When true, `max_lifetime` must be set and both protection and processing
    /// operations are denied after it elapses. NIST SP 800-57 permits some
    /// deactivated keys to process previously protected data; deployments that
    /// require that recipient-usage/archive behavior must leave this strict mode
    /// disabled until a separately authorized archival-processing path is configured.
    #[serde(default)]
    pub enforce_cryptoperiod: bool,
}

impl KeyPolicy {
    /// Managed AES has a key-wide operation budget retained independently of backups.
    pub fn managed_symmetric(limit: u64) -> Self {
        let mut policy = Self::default_dek();
        policy.id = PolicyId::new("default-managed-aes");
        policy.name = "Managed AES operation budget".into();
        policy.applies_to = vec![KeyType::Symmetric];
        policy.max_usage_count = Some(limit);
        policy
    }
    pub fn raw_gcm(limit: u64) -> Self {
        let mut policy = Self::managed_symmetric(limit);
        policy.id = PolicyId::new("default-raw-gcm");
        policy.name = "Raw AES-GCM operation budget".into();
        policy.applies_to = vec![KeyType::RawAes128Gcm, KeyType::RawAes256Gcm];
        policy
    }

    /// P005: Default DEK policy with optional strict cryptoperiod enforcement.
    /// - Rotation trigger: 90 days
    /// - Grace period: 7 days
    /// - Hard expiration: 97 days (rotation + grace)
    /// - Enforced: Based on CITADEL_ENFORCE_CRYPTOPERIODS env var
    pub fn default_dek() -> Self {
        let enforce = std::env::var("CITADEL_ENFORCE_CRYPTOPERIODS")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);

        Self {
            id: PolicyId::new("default-dek"),
            name: "Default DEK Policy (NIST SP 800-57)".into(),
            applies_to: vec![KeyType::DataEncrypting],
            rotation_triggers: vec![RotationTrigger::Age(Duration::from_secs(90 * 86400))],
            rotation_grace_period: Duration::from_secs(7 * 86400),
            max_lifetime: Some(Duration::from_secs(97 * 86400)), // P005: rotation + grace
            max_usage_count: None,
            auto_rotate: false,
            min_versions_retained: 3,
            enforce_cryptoperiod: enforce,
        }
    }

    /// P005: Default KEK policy with optional strict cryptoperiod enforcement.
    /// - Rotation trigger: 365 days
    /// - Grace period: 30 days
    /// - Hard expiration: 395 days (rotation + grace)
    /// - Enforced: Based on CITADEL_ENFORCE_CRYPTOPERIODS env var
    pub fn default_kek() -> Self {
        let enforce = std::env::var("CITADEL_ENFORCE_CRYPTOPERIODS")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);

        Self {
            id: PolicyId::new("default-kek"),
            name: "Default KEK Policy (NIST SP 800-57)".into(),
            applies_to: vec![KeyType::KeyEncrypting],
            rotation_triggers: vec![RotationTrigger::Age(Duration::from_secs(365 * 86400))],
            rotation_grace_period: Duration::from_secs(30 * 86400),
            max_lifetime: Some(Duration::from_secs(395 * 86400)), // P005: rotation + grace
            max_usage_count: None,
            auto_rotate: false,
            min_versions_retained: 5,
            enforce_cryptoperiod: enforce,
        }
    }

    /// P005: Default Root policy with optional strict cryptoperiod enforcement.
    /// - Rotation trigger: 730 days (2 years)
    /// - Grace period: 90 days
    /// - Hard expiration: 820 days (rotation + grace)
    /// - Enforced: Based on CITADEL_ENFORCE_CRYPTOPERIODS env var
    pub fn default_root() -> Self {
        let enforce = std::env::var("CITADEL_ENFORCE_CRYPTOPERIODS")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);

        Self {
            id: PolicyId::new("default-root"),
            name: "Default Root Policy (NIST SP 800-57)".into(),
            applies_to: vec![KeyType::Domain],
            rotation_triggers: vec![RotationTrigger::Age(Duration::from_secs(730 * 86400))],
            rotation_grace_period: Duration::from_secs(90 * 86400),
            max_lifetime: Some(Duration::from_secs(820 * 86400)), // P005: rotation + grace
            max_usage_count: None,
            auto_rotate: false,
            min_versions_retained: 10,
            enforce_cryptoperiod: enforce,
        }
    }
}

// ---------------------------------------------------------------------------
// Policy evaluator
// ---------------------------------------------------------------------------

/// Result of evaluating a policy against a key.
#[derive(Clone, Debug)]
pub enum PolicyVerdict {
    /// Key is compliant — no action needed.
    Compliant,
    /// Key needs rotation.
    RotationNeeded { reason: String },
    /// Key is approaching a trigger threshold (warning).
    Warning { reason: String },
    /// Key has exceeded max_usage_count.
    UsageLimitExceeded { count: u64, limit: u64 },
    /// P005: Key has exceeded max_lifetime with enforcement enabled.
    /// This is a HARD STOP — key CANNOT be used for any operations.
    Expired { age_days: i64, limit_days: u64 },
}

impl PolicyVerdict {
    pub(crate) fn rotation_reason(&self) -> Option<String> {
        match self {
            Self::RotationNeeded { reason } => Some(reason.clone()),
            Self::UsageLimitExceeded { count, limit } => {
                Some(format!("usage {} reached limit {}", count, limit))
            }
            _ => None,
        }
    }

    pub fn needs_rotation(&self) -> bool {
        matches!(
            self,
            Self::RotationNeeded { .. } | Self::UsageLimitExceeded { .. }
        )
    }

    /// P005: Check if key is expired and operations must be denied.
    pub fn is_expired(&self) -> bool {
        matches!(self, Self::Expired { .. })
    }
}

/// Evaluate a policy against a key's current metadata.
pub fn evaluate(policy: &KeyPolicy, key: &KeyMetadata) -> PolicyVerdict {
    evaluate_at(policy, key, Timestamp::now())
}

fn evaluate_at(policy: &KeyPolicy, key: &KeyMetadata, now: Timestamp) -> PolicyVerdict {
    // Only evaluate active keys for rotation
    if key.state != KeyState::Active {
        return PolicyVerdict::Compliant;
    }

    // P005: Check hard expiration when cryptoperiod enforcement is enabled
    if policy.enforce_cryptoperiod {
        if let Some(max_lifetime) = policy.max_lifetime {
            if let Some(activated) = key.activated_at {
                let age = now.duration_since(activated);
                let lifetime = jiff::SignedDuration::try_from(max_lifetime)
                    .unwrap_or(jiff::SignedDuration::MAX);

                if age >= lifetime {
                    // HARD STOP - key is expired and cannot be used
                    return PolicyVerdict::Expired {
                        age_days: age.as_hours() / 24,
                        limit_days: max_lifetime.as_secs() / 86400,
                    };
                }

                // Warn at 80% of max_lifetime (earlier than rotation trigger)
                let warn_threshold = jiff::SignedDuration::try_from(Duration::from_secs(
                    (max_lifetime.as_secs() as f64 * 0.8) as u64,
                ))
                .unwrap_or(jiff::SignedDuration::MAX);

                if age >= warn_threshold {
                    let pct = (age.as_nanos() * 100) / lifetime.as_nanos();
                    tracing::warn!(
                        key_id = %key.id,
                        age_days = age.as_hours() / 24,
                        limit_days = max_lifetime.as_secs() / 86400,
                        percent = pct,
                        "key approaching cryptoperiod expiration ({}%)", pct
                    );
                }
            }
        } else {
            // Enforcement enabled but no max_lifetime set - log warning
            tracing::warn!(
                key_id = %key.id,
                policy_id = %policy.id,
                "cryptoperiod enforcement enabled but max_lifetime not set"
            );
        }
    }

    // Warnings must not hide a due trigger later in the policy.
    let mut warning = None;
    // Check usage count limit
    if let Some(max_count) = policy.max_usage_count {
        if key.usage_count >= max_count {
            return PolicyVerdict::UsageLimitExceeded {
                count: key.usage_count,
                limit: max_count,
            };
        }
        // Warn at 90%
        let threshold = ((u128::from(max_count) * 9) / 10) as u64;
        if key.usage_count >= threshold {
            warning = Some(PolicyVerdict::Warning {
                reason: format!(
                    "usage {}/{} ({}%)",
                    key.usage_count,
                    max_count,
                    u128::from(key.usage_count) * 100 / u128::from(max_count)
                ),
            });
        }
    }

    // Usage triggers do not depend on an activation timestamp.
    for trigger in &policy.rotation_triggers {
        if let RotationTrigger::UsageCount(limit) = trigger {
            if key.usage_count >= *limit {
                return PolicyVerdict::RotationNeeded {
                    reason: format!(
                        "usage {} reached rotation threshold {}",
                        key.usage_count, limit
                    ),
                };
            }
        }
    }

    // Check all age-based triggers before returning an advisory warning.
    if let Some(activated) = key.activated_at {
        let age = now.duration_since(activated);
        for trigger in &policy.rotation_triggers {
            if let RotationTrigger::Age(max_age) = trigger {
                let maximum_age =
                    jiff::SignedDuration::try_from(*max_age).unwrap_or(jiff::SignedDuration::MAX);
                if age >= maximum_age {
                    return PolicyVerdict::RotationNeeded {
                        reason: format!(
                            "age {} exceeds max {}",
                            format_duration(age),
                            format_std_duration(*max_age)
                        ),
                    };
                }
                // Warn at 90%
                let warn_threshold = jiff::SignedDuration::try_from(Duration::from_secs(
                    (max_age.as_secs() as f64 * 0.9) as u64,
                ))
                .unwrap_or(jiff::SignedDuration::MAX);
                if age >= warn_threshold && warning.is_none() {
                    warning = Some(PolicyVerdict::Warning {
                        reason: format!(
                            "age {} approaching max {}",
                            format_duration(age),
                            format_std_duration(*max_age),
                        ),
                    });
                }
            }
        }
    }

    warning.unwrap_or(PolicyVerdict::Compliant)
}

fn format_duration(d: jiff::SignedDuration) -> String {
    let days = d.as_hours() / 24;
    if days > 0 {
        format!("{}d", days)
    } else {
        format!("{}h", d.as_hours())
    }
}

fn format_std_duration(d: Duration) -> String {
    let days = d.as_secs() / 86400;
    if days > 0 {
        format!("{}d", days)
    } else {
        format!("{}h", d.as_secs() / 3600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::KeyId;

    fn fixture() -> (KeyPolicy, KeyMetadata, Timestamp) {
        let now: Timestamp = "2026-12-09T12:00:00Z".parse().unwrap();
        let mut policy = KeyPolicy::default_dek();
        policy.enforce_cryptoperiod = false;
        policy.rotation_triggers = vec![];
        let key = KeyMetadata {
            id: KeyId::new("policy-fixture"),
            name: "fixture".into(),
            key_type: KeyType::DataEncrypting,
            state: KeyState::Active,
            policy_id: Some(policy.id.clone()),
            parent_id: None,
            created_at: now,
            updated_at: now,
            activated_at: Some(now - jiff::SignedDuration::from_secs(95)),
            rotated_at: None,
            revoked_at: None,
            destroyed_at: None,
            versions: vec![],
            current_version: 1,
            primary_revision: 0,
            rotation_schedule: None,
            destruction_schedules: Default::default(),
            retirement: None,
            usage_count: 95,
            tags: Default::default(),
        };
        (policy, key, now)
    }

    #[test]
    fn due_age_takes_precedence_over_usage_warning() {
        let (mut policy, key, now) = fixture();
        policy.max_usage_count = Some(100);
        policy.rotation_triggers = vec![RotationTrigger::Age(Duration::from_secs(90))];
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::RotationNeeded { .. }
        ));
    }

    #[test]
    fn due_age_takes_precedence_over_warning_in_either_order() {
        let (mut policy, key, now) = fixture();
        policy.rotation_triggers = vec![
            RotationTrigger::Age(Duration::from_secs(100)),
            RotationTrigger::Age(Duration::from_secs(90)),
        ];
        for _ in 0..2 {
            assert!(matches!(
                evaluate_at(&policy, &key, now),
                PolicyVerdict::RotationNeeded { .. }
            ));
            policy.rotation_triggers.reverse();
        }
    }

    #[test]
    fn usage_trigger_boundary_without_activation_timestamp() {
        let (mut policy, mut key, now) = fixture();
        key.activated_at = None;
        policy.rotation_triggers = vec![RotationTrigger::UsageCount(95)];
        for (count, due) in [(94, false), (95, true), (96, true)] {
            key.usage_count = count;
            assert_eq!(evaluate_at(&policy, &key, now).needs_rotation(), due);
        }
    }

    #[test]
    fn expiration_then_usage_limit_precede_rotation() {
        let (mut policy, key, now) = fixture();
        policy.rotation_triggers = vec![RotationTrigger::UsageCount(1)];
        policy.max_usage_count = Some(95);
        policy.max_lifetime = Some(Duration::from_secs(95));
        policy.enforce_cryptoperiod = true;
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::Expired { .. }
        ));
        policy.enforce_cryptoperiod = false;
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::UsageLimitExceeded { .. }
        ));
    }

    #[test]
    fn warning_compliant_and_inactive_controls() {
        let (mut policy, mut key, now) = fixture();
        policy.rotation_triggers = vec![RotationTrigger::Age(Duration::from_secs(100))];
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::Warning { .. }
        ));
        key.activated_at = Some(now);
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::Compliant
        ));
        key.state = KeyState::Revoked;
        policy.rotation_triggers = vec![RotationTrigger::UsageCount(0)];
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::Compliant
        ));
    }

    #[test]
    fn usage_warning_handles_full_counter_range_and_zero_limit() {
        let (mut policy, mut key, now) = fixture();
        policy.max_usage_count = Some(u64::MAX);
        key.usage_count = u64::MAX - 1;
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::Warning { .. }
        ));
        policy.max_usage_count = Some(0);
        key.usage_count = 0;
        assert!(matches!(
            evaluate_at(&policy, &key, now),
            PolicyVerdict::UsageLimitExceeded { .. }
        ));
    }

    #[tokio::test]
    async fn rotation_queues_include_usage_limits_and_triggers() {
        use crate::{InMemoryAuditSink, InMemoryBackend, Keystore, StorageBackend};
        use std::sync::Arc;
        let storage = Arc::new(InMemoryBackend::new());
        let mut ks = Keystore::with_master_key(
            storage.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0xA7; 32],
        );
        let (mut policy, mut key, _) = fixture();
        // Metadata-only fixture: no secret material or cryptographic operations.
        key.activated_at = Some(Timestamp::now());
        policy.max_lifetime = None;
        policy.max_usage_count = Some(95);
        storage.put(&key).unwrap();
        ks.register_policy(policy.clone());
        for use_trigger in [false, true] {
            if use_trigger {
                policy.max_usage_count = None;
                policy.rotation_triggers = vec![RotationTrigger::UsageCount(95)];
                ks.register_policy(policy.clone());
            }
            assert_eq!(ks.check_rotation_due().await.unwrap()[0].0, key.id);
            assert_eq!(ks.check_adaptive_rotation_due().await.unwrap()[0].0, key.id);
        }
        // Neither advisory warnings nor inactive keys should enter either queue.
        policy.rotation_triggers.clear();
        policy.max_usage_count = Some(100);
        ks.register_policy(policy);
        assert!(ks.check_rotation_due().await.unwrap().is_empty());
        assert!(ks.check_adaptive_rotation_due().await.unwrap().is_empty());
        key.state = KeyState::Revoked;
        key.usage_count = 100;
        storage.put(&key).unwrap();
        assert!(ks.check_rotation_due().await.unwrap().is_empty());
        assert!(ks.check_adaptive_rotation_due().await.unwrap().is_empty());
    }

    #[test]
    fn doctor_missing_policy_is_failure_with_mixed_verdict_counts() {
        use crate::doctor::{check_no_expired_keys, CheckStatus};
        let (mut policy, mut key, _) = fixture();
        policy.enforce_cryptoperiod = true;
        policy.max_lifetime = Some(Duration::from_secs(60));
        key.activated_at = Some(Timestamp::now() - jiff::SignedDuration::from_secs(120));
        let mut missing = key.clone();
        missing.id = KeyId::new("missing-policy-fixture");
        missing.policy_id = Some(PolicyId::new("unregistered"));
        let report =
            check_no_expired_keys(&[key, missing], &[(policy.id.as_str().to_string(), policy)]);
        assert_eq!(report.status, CheckStatus::Fail);
        assert!(report
            .detail
            .contains("1 active key(s) reference unavailable policies"));
        assert!(report
            .detail
            .contains("1 key(s) exceed enforced cryptoperiods"));
        assert!(report.remediation.unwrap().contains("registrations"));
    }

    #[tokio::test]
    async fn doctor_policy_registration_reconciles_missing_reference() {
        use crate::doctor::{check_no_expired_keys, CheckStatus};
        use crate::{InMemoryAuditSink, InMemoryBackend, Keystore, StorageBackend};
        use std::sync::Arc;
        let storage = Arc::new(InMemoryBackend::new());
        let mut ks = Keystore::with_master_key(
            storage.clone(),
            Arc::new(InMemoryAuditSink::new()),
            [0xA7; 32],
        );
        let (mut policy, mut key, _) = fixture();
        policy.max_usage_count = None;
        storage.put(&key).unwrap();
        assert!(matches!(
            ks.evaluate_policy(&key.id).await,
            Err(crate::KeystoreError::PolicyNotFound(_))
        ));
        assert_eq!(
            check_no_expired_keys(&[key.clone()], &[]).status,
            CheckStatus::Fail
        );
        ks.register_policy(policy.clone());
        assert!(matches!(
            ks.evaluate_policy(&key.id).await.unwrap(),
            PolicyVerdict::Compliant
        ));
        assert_eq!(
            check_no_expired_keys(&[key.clone()], &[(policy.id.as_str().to_string(), policy)])
                .status,
            CheckStatus::Pass
        );
        // No policy is an allowed configuration; inactive references are not evaluated.
        key.policy_id = None;
        assert_eq!(
            check_no_expired_keys(&[key.clone()], &[]).status,
            CheckStatus::Pass
        );
        key.policy_id = Some(PolicyId::new("unregistered"));
        for state in [KeyState::Pending, KeyState::Revoked, KeyState::Destroyed] {
            key.state = state;
            assert_eq!(
                check_no_expired_keys(&[key.clone()], &[]).status,
                CheckStatus::Pass
            );
        }
    }

    #[test]
    fn doctor_distinguishes_expired_due_and_compliant_keys() {
        use crate::doctor::{check_no_expired_keys, CheckStatus};
        let (mut policy, mut key, _) = fixture();
        key.activated_at = Some(Timestamp::now() - jiff::SignedDuration::from_secs(120));
        policy.max_lifetime = Some(Duration::from_secs(60));
        policy.enforce_cryptoperiod = true;
        let check = |p: &KeyPolicy, k: &KeyMetadata| {
            check_no_expired_keys(
                std::slice::from_ref(k),
                &[(p.id.as_str().to_string(), p.clone())],
            )
        };
        assert_eq!(check(&policy, &key).status, CheckStatus::Fail);
        policy.enforce_cryptoperiod = false;
        assert_eq!(check(&policy, &key).status, CheckStatus::Pass);
        policy.rotation_triggers = vec![RotationTrigger::UsageCount(95)];
        assert_eq!(check(&policy, &key).status, CheckStatus::Warn);
        key.state = KeyState::Revoked;
        assert_eq!(check(&policy, &key).status, CheckStatus::Pass);
    }
}
