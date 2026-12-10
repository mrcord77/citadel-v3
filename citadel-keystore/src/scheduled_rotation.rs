//! Durable one-shot and periodic rotation for a software single-writer keystore.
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
        self.schedule_rotation_with_period(
            id,
            operation_id,
            expected_revision,
            rotate_at,
            issuer_key_id,
            None,
        )
        .await
    }

    /// Accept one rotation or an explicit fixed cadence. An omitted period keeps
    /// the original one-shot contract. The first eligible timestamp is immutable.
    pub async fn schedule_rotation_with_period(
        &self,
        id: &KeyId,
        operation_id: &str,
        expected_revision: u64,
        rotate_at: Timestamp,
        issuer_key_id: &str,
        period_seconds: Option<u64>,
    ) -> Result<ScheduledRotation, KeystoreError> {
        if let Some(period) = period_seconds {
            next_rotation_after(rotate_at, period, rotate_at)?;
        }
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
                    && prior.recurrence.as_ref().map(|r| r.period_seconds) == period_seconds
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
        if period_seconds.is_some() {
            self.recurring_software_custody(&meta).await?;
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
            recurrence: period_seconds.map(|period_seconds| RotationRecurrence {
                period_seconds,
                next_rotate_at: rotate_at,
                expected_revision: scheduled_revision,
                completed_rotations: 0,
            }),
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
                period_seconds,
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
        if schedule.status != ScheduledRotationStatus::Pending || now < schedule.due_at() {
            return Ok(schedule);
        }
        if meta.primary_revision != schedule.required_primary_revision() {
            return self
                .store_blocked_rotation(meta, schedule, "primary revision changed")
                .map_err(RotateError);
        }
        if meta.state != KeyState::Active || meta.activated_at != schedule.expected_activation {
            return self
                .store_blocked_rotation(meta, schedule, "key activation changed")
                .map_err(RotateError);
        }
        if let Some(recurrence) = &schedule.recurrence {
            match self.recurring_software_custody(&meta).await {
                Ok(()) => {}
                Err(error @ KeystoreError::StorageError(_)) => return Err(RotateError(error)),
                Err(_) => {
                    return self
                        .store_blocked_rotation(
                            meta,
                            schedule,
                            "recurring software custody unavailable",
                        )
                        .map_err(RotateError)
                }
            }
            match recurrence.advance(schedule.rotate_at, schedule.scheduled_revision, now) {
                Ok(next) => schedule.recurrence = Some(next),
                Err(_) => {
                    return self
                        .store_blocked_rotation(
                            meta,
                            schedule,
                            "recurring rotation state or timestamp invalid",
                        )
                        .map_err(RotateError)
                }
            }
        }
        let required_revision = schedule.required_primary_revision();
        self.rotate_metadata(id, meta, Some(required_revision), Some(&mut schedule))
            .await?;
        Ok(schedule)
    }

    async fn recurring_software_custody(
        &self,
        metadata: &KeyMetadata,
    ) -> Result<(), KeystoreError> {
        if self.device_root.is_some() {
            return Err(KeystoreError::PolicyViolation(
                "recurring rotation requires software custody".into(),
            ));
        }
        let mut current = metadata.clone();
        for _ in 0..10 {
            if current.state != KeyState::Active {
                return Err(KeystoreError::PolicyViolation(
                    "recurring rotation requires an active software hierarchy".into(),
                ));
            }
            if self.live_provider(&current.id).is_some()
                || current.versions.iter().any(|v| {
                    matches!(
                        v.secret_key_material,
                        SecretKeyMaterial::LiveKek(_) | SecretKeyMaterial::DeviceWrapped(_)
                    )
                })
            {
                return Err(KeystoreError::PolicyViolation(
                    "recurring rotation requires software custody".into(),
                ));
            }
            match &current.parent_id {
                Some(parent) => current = self.get(parent).await?,
                None => return Ok(()),
            }
        }
        Err(KeystoreError::PolicyViolation(
            "recurring rotation hierarchy is too deep".into(),
        ))
    }
}

impl RotationRecurrence {
    fn advance(
        &self,
        anchor: Timestamp,
        scheduled_revision: u64,
        now: Timestamp,
    ) -> Result<Self, KeystoreError> {
        if scheduled_revision.checked_add(self.completed_rotations) != Some(self.expected_revision)
            || self.next_rotate_at < anchor
            || (self.completed_rotations == 0 && self.next_rotate_at != anchor)
        {
            return Err(KeystoreError::PolicyViolation(
                "invalid recurring rotation state".into(),
            ));
        }
        let mut next = self.clone();
        next.next_rotate_at = next_rotation_after(anchor, self.period_seconds, now)?;
        next.completed_rotations = self.completed_rotations.checked_add(1).ok_or_else(|| {
            KeystoreError::PolicyViolation("recurring rotation count exhausted".into())
        })?;
        Ok(next)
    }
}

fn next_rotation_after(
    anchor: Timestamp,
    period_seconds: u64,
    now: Timestamp,
) -> Result<Timestamp, KeystoreError> {
    if period_seconds == 0 || now < anchor {
        return Err(KeystoreError::PolicyViolation(
            "invalid recurring rotation period or clock".into(),
        ));
    }
    let period = i128::from(period_seconds) * 1_000_000_000;
    let periods = (now.as_nanosecond() - anchor.as_nanosecond()) / period + 1;
    Timestamp::from_nanosecond(anchor.as_nanosecond() + periods * period).map_err(|_| {
        KeystoreError::PolicyViolation("next recurring rotation exceeds timestamp range".into())
    })
}

#[cfg(test)]
#[path = "scheduled_rotation_tests.rs"]
mod tests;
