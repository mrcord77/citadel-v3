//! Durable one-shot rotation scheduling for a single-writer keystore.
use super::*;

impl Keystore {
    /// Register one durable rotation. The caller must authorize the issuer.
    /// Consumes a primary revision, preventing replay after a terminal schedule
    /// is replaced. Only the latest schedule and its result are retained.
    pub async fn schedule_rotation(
        &self,
        id: &KeyId,
        operation_id: &str,
        expected_revision: u64,
        rotate_at: Timestamp,
        issuer_key_id: &str,
    ) -> Result<ScheduledRotation, KeystoreError> {
        for value in [operation_id, issuer_key_id] {
            if value.is_empty()
                || value.len() > 128
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                return Err(KeystoreError::PolicyViolation(
                    "invalid schedule identity".into(),
                ));
            }
        }
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await?;
        if let Some(prior) = &meta.rotation_schedule {
            if prior.operation_id == operation_id {
                if prior.expected_revision == expected_revision
                    && prior.rotate_at == rotate_at
                    && prior.issuer_key_id == issuer_key_id
                {
                    return Ok(prior.clone());
                }
                return Err(KeystoreError::PolicyViolation(
                    "schedule operation conflict".into(),
                ));
            }
            if prior.status == ScheduledRotationStatus::Pending {
                return Err(KeystoreError::PolicyViolation(
                    "a rotation is already pending".into(),
                ));
            }
        }
        if meta.state != KeyState::Active {
            return Err(KeystoreError::NotActive(id.clone()));
        }
        if meta.primary_revision != expected_revision {
            return Err(KeystoreError::PolicyViolation(
                "primary revision conflict".into(),
            ));
        }
        let scheduled_revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| KeystoreError::StorageError("primary revision exhausted".into()))?;
        let schedule = ScheduledRotation {
            operation_id: operation_id.into(),
            issuer_key_id: issuer_key_id.into(),
            expected_revision,
            scheduled_revision,
            rotate_at,
            expected_activation: meta.activated_at,
            status: ScheduledRotationStatus::Pending,
            result_version: None,
            result_revision: None,
            failure: None,
        };
        meta.primary_revision = scheduled_revision;
        meta.rotation_schedule = Some(schedule.clone());
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::RotationScheduled {
                operation_id: schedule.operation_id.clone(),
                issuer_key_id: schedule.issuer_key_id.clone(),
                scheduled_revision,
                rotate_at,
            },
        ));
        Ok(schedule)
    }

    pub async fn scheduled_rotation(
        &self,
        id: &KeyId,
    ) -> Result<Option<ScheduledRotation>, KeystoreError> {
        Ok(self.get(id).await?.rotation_schedule)
    }

    /// Trusted denial path for the control plane after it rechecks the issuer.
    /// Terminal outcomes remain immutable. Transient authority outages should
    /// leave the pending schedule intact for a later retry.
    pub async fn block_scheduled_rotation(
        &self,
        id: &KeyId,
        operation_id: &str,
        expected_scheduled_revision: u64,
        reason: &str,
    ) -> Result<ScheduledRotation, KeystoreError> {
        if reason.is_empty() || reason.len() > 256 {
            return Err(KeystoreError::PolicyViolation(
                "invalid schedule denial".into(),
            ));
        }
        let _guard = self.lock_mutation(id).await;
        let meta = self.get(id).await?;
        let schedule = Self::matching_schedule(&meta, operation_id, expected_scheduled_revision)?;
        if schedule.status != ScheduledRotationStatus::Pending {
            return Ok(schedule);
        }
        self.store_blocked_rotation(meta, schedule, reason)
    }

    /// Serialize cancellation and worker publication under the same key lock.
    pub async fn cancel_scheduled_rotation(
        &self,
        id: &KeyId,
        operation_id: &str,
        scheduled_revision: u64,
        actor_key_id: &str,
    ) -> Result<ScheduledRotation, KeystoreError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await?;
        let mut schedule = Self::matching_schedule(&meta, operation_id, scheduled_revision)?;
        if schedule.status == ScheduledRotationStatus::Cancelled {
            return Ok(schedule);
        }
        if schedule.status != ScheduledRotationStatus::Pending {
            return Err(KeystoreError::PolicyViolation(
                "schedule already terminal".into(),
            ));
        }
        let revision = meta
            .primary_revision
            .checked_add(1)
            .ok_or_else(|| KeystoreError::StorageError("primary revision exhausted".into()))?;
        schedule.status = ScheduledRotationStatus::Cancelled;
        schedule.result_revision = Some(revision);
        meta.primary_revision = revision;
        meta.rotation_schedule = Some(schedule.clone());
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::RotationScheduleCancelled {
                operation_id: operation_id.into(),
                actor_key_id: actor_key_id.into(),
                scheduled_revision,
            },
        ));
        Ok(schedule)
    }

    fn matching_schedule(
        meta: &KeyMetadata,
        operation_id: &str,
        expected_scheduled_revision: u64,
    ) -> Result<ScheduledRotation, KeystoreError> {
        meta.rotation_schedule
            .as_ref()
            .filter(|s| {
                s.operation_id == operation_id
                    && s.scheduled_revision == expected_scheduled_revision
            })
            .cloned()
            .ok_or_else(|| KeystoreError::PolicyViolation("rotation schedule unavailable".into()))
    }

    fn store_blocked_rotation(
        &self,
        mut meta: KeyMetadata,
        mut schedule: ScheduledRotation,
        reason: &str,
    ) -> Result<ScheduledRotation, KeystoreError> {
        schedule.status = ScheduledRotationStatus::Blocked;
        schedule.failure = Some(reason.into());
        meta.rotation_schedule = Some(schedule.clone());
        meta.updated_at = Timestamp::now();
        self.storage.put(&meta)?;
        self.audit.record(AuditEvent::key_event(
            &meta.id,
            meta.key_type,
            meta.state,
            AuditAction::RotationScheduleBlocked {
                operation_id: schedule.operation_id.clone(),
                reason: reason.into(),
            },
        ));
        Ok(schedule)
    }

    /// Execute a due operation after the caller rechecks its issuer's authorization.
    /// The single-instance mutation lock and supported single-writer backend protect
    /// selection, rotation, and completion. Publication is one metadata replacement.
    pub async fn run_scheduled_rotation(
        &self,
        id: &KeyId,
        operation_id: &str,
        expected_scheduled_revision: u64,
        now: Timestamp,
    ) -> Result<ScheduledRotation, RotateError> {
        let _guard = self.lock_mutation(id).await;
        let meta = self.get(id).await.map_err(RotateError)?;
        let mut schedule =
            Self::matching_schedule(&meta, operation_id, expected_scheduled_revision)
                .map_err(RotateError)?;
        if schedule.status != ScheduledRotationStatus::Pending || now < schedule.rotate_at {
            return Ok(schedule);
        }
        if meta.primary_revision != schedule.scheduled_revision {
            return self
                .store_blocked_rotation(meta, schedule, "primary revision changed")
                .map_err(RotateError);
        }
        if meta.state != KeyState::Active || meta.activated_at != schedule.expected_activation {
            return self
                .store_blocked_rotation(meta, schedule, "key activation changed")
                .map_err(RotateError);
        }
        let (version, revision) = self
            .rotate_metadata(
                id,
                meta,
                Some(schedule.scheduled_revision),
                Some(schedule.clone()),
            )
            .await?;
        schedule.status = ScheduledRotationStatus::Completed;
        schedule.result_version = Some(version);
        schedule.result_revision = Some(revision);
        Ok(schedule)
    }
}

#[cfg(test)]
#[path = "scheduled_rotation_tests.rs"]
mod tests;
