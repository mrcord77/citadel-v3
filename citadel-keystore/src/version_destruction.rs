//! Delayed destruction of native leaf versions for a single-writer backend.
use super::*;

/// A request must allow at least one full day for review and restoration.
pub const MIN_DESTRUCTION_DELAY_SECONDS: i64 = 86_400;

fn identity(value: &str) -> Result<(), KeystoreError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(KeystoreError::PolicyViolation(
            "invalid destruction identity".into(),
        ));
    }
    Ok(())
}

fn matching(
    meta: &KeyMetadata,
    version: u32,
    operation: &str,
    revision: u64,
) -> Result<VersionDestruction, KeystoreError> {
    meta.destruction_schedules
        .get(&version)
        .filter(|job| job.operation_id == operation && job.scheduled_revision == revision)
        .cloned()
        .ok_or_else(|| KeystoreError::PolicyViolation("destruction request unavailable".into()))
}

impl Keystore {
    /// Trusted control-plane primitive. The caller authorizes the requester and
    /// obtains a documented retention clearance before registering this request.
    /// Registration disables the version and persists its receipt atomically.
    #[allow(clippy::too_many_arguments)]
    pub async fn schedule_version_destruction(
        &self,
        id: &KeyId,
        version: u32,
        operation_id: &str,
        expected_revision: u64,
        destroy_at: Timestamp,
        requester: &str,
        retention_clearance_id: &str,
        now: Timestamp,
    ) -> Result<VersionDestruction, KeystoreError> {
        for value in [operation_id, requester, retention_clearance_id] {
            identity(value)?;
        }
        if !self.storage.retains_version_denials() {
            return Err(KeystoreError::PolicyViolation(
                "permanent version denial authority required".into(),
            ));
        }
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await?;
        if let Some(prior) = meta.destruction_schedules.get(&version) {
            if prior.operation_id == operation_id {
                if prior.expected_revision == expected_revision
                    && prior.destroy_at == destroy_at
                    && prior.requester_key_id == requester
                    && prior.retention_clearance_id == retention_clearance_id
                {
                    return Ok(prior.clone());
                }
                return Err(KeystoreError::PolicyViolation(
                    "destruction operation conflict".into(),
                ));
            }
            if matches!(
                prior.status,
                VersionDestructionStatus::AwaitingApproval | VersionDestructionStatus::Approved
            ) {
                return Err(KeystoreError::PolicyViolation(
                    "destruction already pending".into(),
                ));
            }
        }
        if meta.state != KeyState::Active || meta.primary_revision != expected_revision {
            return Err(KeystoreError::PolicyViolation(
                "destruction revision or lifecycle conflict".into(),
            ));
        }
        // Hierarchy and external-provider destruction need distinct acknowledgments.
        // This operation only publishes removal of the native leaf material.
        if !matches!(
            meta.key_type,
            KeyType::DataEncrypting
                | KeyType::Signing
                | KeyType::MlDsa87
                | KeyType::EcdsaP256
                | KeyType::EcdsaP384
                | KeyType::EcdsaSecp256k1
                | KeyType::RsaPss3072Sha256
                | KeyType::RsaPkcs13072Sha256
                | KeyType::SlhDsaSha2128s
                | KeyType::Ed25519
                | KeyType::RsaOaep3072Sha256
        ) || meta.versions.iter().any(|v| {
            matches!(v.record_suite, Some(RecordSuite::DualProvider))
                || matches!(v.secret_key_material, SecretKeyMaterial::LiveKek(_))
        }) || self.live_provider(id).is_some()
        {
            return Err(KeystoreError::PolicyViolation(
                "unsupported destruction provider or purpose".into(),
            ));
        }
        if destroy_at.duration_since(now).as_secs() < MIN_DESTRUCTION_DELAY_SECONDS {
            return Err(KeystoreError::PolicyViolation(
                "destruction requires a full day review window".into(),
            ));
        }
        let selected = meta
            .versions
            .iter_mut()
            .find(|v| v.version == version)
            .ok_or_else(|| KeystoreError::PolicyViolation("version unavailable".into()))?;
        if selected.is_destroyed() {
            return Err(KeystoreError::PolicyViolation("version unavailable".into()));
        }
        selected.disabled = true;
        let revision = meta
            .primary_revision
            .checked_add(1)
            .ok_or_else(|| KeystoreError::StorageError("primary revision exhausted".into()))?;
        let job = VersionDestruction {
            operation_id: operation_id.into(),
            requester_key_id: requester.into(),
            approver_key_id: None,
            retention_clearance_id: retention_clearance_id.into(),
            requested_at: now,
            destroy_at,
            expected_revision,
            scheduled_revision: revision,
            status: VersionDestructionStatus::AwaitingApproval,
            result_revision: None,
        };
        meta.primary_revision = revision;
        self.publish_destruction(meta, version, job, requester)
    }

    pub async fn version_destruction(
        &self,
        id: &KeyId,
        version: u32,
    ) -> Result<Option<VersionDestruction>, KeystoreError> {
        let meta = self.get(id).await?;
        if meta.get_version(version).is_none() {
            return Err(KeystoreError::PolicyViolation("version unavailable".into()));
        }
        Ok(meta.destruction_schedules.get(&version).cloned())
    }

    /// The control plane verifies this is a different currently authorized manager
    /// and that the approver accepted the recorded retention clearance.
    pub async fn approve_version_destruction(
        &self,
        id: &KeyId,
        version: u32,
        operation: &str,
        scheduled_revision: u64,
        approver: &str,
        now: Timestamp,
    ) -> Result<VersionDestruction, KeystoreError> {
        identity(approver)?;
        let _guard = self.lock_mutation(id).await;
        let meta = self.get(id).await?;
        let mut job = matching(&meta, version, operation, scheduled_revision)?;
        if job.requester_key_id == approver {
            return Err(KeystoreError::PolicyViolation(
                "separate approval required".into(),
            ));
        }
        if job.status == VersionDestructionStatus::Approved
            && job.approver_key_id.as_deref() == Some(approver)
        {
            return Ok(job);
        }
        if job.status != VersionDestructionStatus::AwaitingApproval || now >= job.destroy_at {
            return Err(KeystoreError::PolicyViolation(
                "request no longer approvable".into(),
            ));
        }
        job.approver_key_id = Some(approver.into());
        job.status = VersionDestructionStatus::Approved;
        self.publish_destruction(meta, version, job, approver)
    }

    /// Cancel before the deadline. Material remains disabled, requiring a separate
    /// authorized enable operation. A terminal receipt cannot authorize a new job.
    pub async fn restore_version_destruction(
        &self,
        id: &KeyId,
        version: u32,
        operation: &str,
        scheduled_revision: u64,
        actor: &str,
        now: Timestamp,
    ) -> Result<VersionDestruction, KeystoreError> {
        identity(actor)?;
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await?;
        let mut job = matching(&meta, version, operation, scheduled_revision)?;
        if job.status == VersionDestructionStatus::Restored {
            return Ok(job);
        }
        if !matches!(
            job.status,
            VersionDestructionStatus::AwaitingApproval | VersionDestructionStatus::Approved
        ) || now >= job.destroy_at
        {
            return Err(KeystoreError::PolicyViolation(
                "request no longer restorable".into(),
            ));
        }
        job.status = VersionDestructionStatus::Restored;
        meta.primary_revision = meta
            .primary_revision
            .checked_add(1)
            .ok_or_else(|| KeystoreError::StorageError("primary revision exhausted".into()))?;
        job.result_revision = Some(meta.primary_revision);
        self.publish_destruction(meta, version, job, actor)
    }

    /// Explicit execution after the deadline. The caller must freshly authorize
    /// both recorded identities and revalidate the retained-copy clearance.
    /// Destroyed material and its receipt publish in a single metadata replacement.
    pub async fn execute_version_destruction(
        &self,
        id: &KeyId,
        version: u32,
        operation: &str,
        scheduled_revision: u64,
        actor: &str,
        now: Timestamp,
    ) -> Result<VersionDestruction, KeystoreError> {
        identity(actor)?;
        if !self.storage.retains_version_denials() {
            return Err(KeystoreError::PolicyViolation(
                "permanent version denial authority required".into(),
            ));
        }
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await?;
        let mut job = matching(&meta, version, operation, scheduled_revision)?;
        if job.status == VersionDestructionStatus::Destroyed {
            // An independent denial may have survived a crash before metadata
            // publication. Complete physical metadata cleanup on a retry.
            if job.result_revision.is_none() {
                meta.primary_revision = meta.primary_revision.checked_add(1).ok_or_else(|| {
                    KeystoreError::StorageError("primary revision exhausted".into())
                })?;
                job.result_revision = Some(meta.primary_revision);
                return self.publish_destruction(meta, version, job, actor);
            }
            return Ok(job);
        }
        if job.status != VersionDestructionStatus::Approved
            || now < job.destroy_at
            || job
                .approver_key_id
                .as_deref()
                .is_none_or(|approver| approver == job.requester_key_id)
            || meta.state != KeyState::Active
        {
            return Err(KeystoreError::PolicyViolation(
                "destruction approval, deadline or lifecycle gate failed".into(),
            ));
        }
        if !matches!(
            meta.key_type,
            KeyType::DataEncrypting
                | KeyType::Signing
                | KeyType::MlDsa87
                | KeyType::EcdsaP256
                | KeyType::EcdsaP384
                | KeyType::EcdsaSecp256k1
                | KeyType::RsaPss3072Sha256
                | KeyType::RsaPkcs13072Sha256
                | KeyType::SlhDsaSha2128s
                | KeyType::Ed25519
                | KeyType::RsaOaep3072Sha256
        ) || meta.versions.iter().any(|v| {
            matches!(v.record_suite, Some(RecordSuite::DualProvider))
                || matches!(v.secret_key_material, SecretKeyMaterial::LiveKek(_))
        }) || self.live_provider(id).is_some()
        {
            return Err(KeystoreError::PolicyViolation(
                "unsupported destruction provider or purpose".into(),
            ));
        }
        self.storage.check_version_retention(id, version)?;
        // Refuse live dependents even when the target was incorrectly classified as
        // a leaf by a custom importer. Storage failures preserve disabled material.
        for child in self.storage.list()? {
            for candidate in &child.versions {
                if !candidate.is_destroyed()
                    && candidate.wrapping_key_id.as_deref() == Some(id.as_str())
                    && candidate
                        .wrapping_key_version
                        .is_none_or(|parent_version| parent_version == version)
                {
                    return Err(KeystoreError::PolicyViolation(
                        "live wrapping dependency blocks destruction".into(),
                    ));
                }
            }
        }
        let selected = meta
            .versions
            .iter_mut()
            .find(|v| v.version == version)
            .ok_or_else(|| KeystoreError::PolicyViolation("version unavailable".into()))?;
        if !selected.disabled || selected.is_destroyed() {
            return Err(KeystoreError::PolicyViolation(
                "version destruction state conflict".into(),
            ));
        }
        selected.secret_key_material.zeroize_and_destroy();
        selected.public_key_hex.zeroize();
        selected.public_key_hex = "DESTROYED".into();
        selected.wrap_nonce_hex = None;
        job.status = VersionDestructionStatus::Destroyed;
        meta.primary_revision = meta
            .primary_revision
            .checked_add(1)
            .ok_or_else(|| KeystoreError::StorageError("primary revision exhausted".into()))?;
        job.result_revision = Some(meta.primary_revision);
        self.publish_destruction(meta, version, job, actor)
    }

    fn publish_destruction(
        &self,
        mut meta: KeyMetadata,
        version: u32,
        job: VersionDestruction,
        actor: &str,
    ) -> Result<VersionDestruction, KeystoreError> {
        meta.destruction_schedules.insert(version, job.clone());
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.audit.record(AuditEvent::key_event(
            &meta.id,
            meta.key_type,
            meta.state,
            AuditAction::VersionDestructionChanged {
                version,
                operation_id: job.operation_id.clone(),
                status: job.status,
                actor_key_id: actor.into(),
                primary_revision: meta.primary_revision,
            },
        ));
        Ok(job)
    }
}

#[cfg(test)]
#[path = "version_destruction_tests.rs"]
mod tests;
