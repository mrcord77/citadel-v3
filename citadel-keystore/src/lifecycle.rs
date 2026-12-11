use super::*;

impl Keystore {
    pub async fn revoke(
        &self,
        id: &KeyId,
        reason: impl Into<String>,
    ) -> Result<(), LifecycleError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await.map_err(LifecycleError)?;
        let observed = meta.clone();
        let reason = reason.into();

        if meta.state != KeyState::Active {
            return Err(LifecycleError(KeystoreError::InvalidTransition {
                id: id.clone(),
                from: meta.state,
                to: KeyState::Revoked,
            }));
        }

        meta.state = KeyState::Revoked;
        meta.revoked_at = Some(Timestamp::now());
        meta.updated_at = Timestamp::now();
        self.storage
            .compare_and_put(&observed, &meta)
            .map_err(LifecycleError)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyRevoked { reason },
        ));
        Ok(())
    }

    /// Revoke a key and cascade `Suspended` state to all descendants.
    ///
    /// P064 — When a KEK is revoked, its children (and their children) are
    /// immediately marked `Suspended`. Suspended keys cannot encrypt or decrypt;
    /// they are operationally blocked until rewrapped under a healthy parent.
    ///
    /// **Why `Suspended` and not `Revoked`?** The children are not individually
    /// compromised — their parent is. `Suspended` is reversible via `rewrap()`:
    /// once the DEK is re-wrapped under a healthy KEK, it can be re-activated.
    ///
    /// Cascade is depth-first and covers all generations of descendants.
    /// If any individual suspend fails, the error is collected but the cascade
    /// continues so that as many children as possible are protected.
    ///
    /// Returns `(revoked_count, suspended_count, Vec<(KeyId, error)>)`.
    pub async fn revoke_cascade(
        &self,
        id: &KeyId,
        reason: impl Into<String>,
    ) -> Result<(usize, usize, Vec<(KeyId, String)>), CascadeError> {
        // Revoke the target key first.
        let reason = reason.into();
        self.revoke(id, reason.clone())
            .await
            .map_err(|e| CascadeError(e.0))?;

        // Walk descendants breadth-first and suspend each.
        let mut suspended = 0usize;
        let mut errors: Vec<(KeyId, String)> = Vec::new();
        let mut queue: Vec<KeyId> = vec![id.clone()];

        while let Some(parent_id) = queue.pop() {
            let children = self
                .storage
                .list_by_parent(&parent_id)
                .map_err(CascadeError)?;

            for entry in children {
                let _guard = self.lock_mutation(&entry.id).await;
                let mut child = match self.get(&entry.id).await {
                    Ok(child) if child.parent_id.as_ref() == Some(&parent_id) => child,
                    Ok(_) => continue,
                    Err(error) => {
                        errors.push((entry.id, error.to_string()));
                        continue;
                    }
                };
                // Skip already-terminal states.
                if matches!(
                    child.state,
                    KeyState::Destroyed | KeyState::Revoked | KeyState::Suspended
                ) {
                    continue;
                }
                // Attempt Active/Rotated → Suspended transition.
                if !child.state.can_transition_to(KeyState::Suspended) {
                    errors.push((
                        child.id.clone(),
                        format!("cannot suspend {} key (state: {})", child.name, child.state),
                    ));
                    continue;
                }
                child.state = KeyState::Suspended;
                child.updated_at = Timestamp::now();
                match self.storage.put(&child) {
                    Ok(_) => {
                        self.audit.record(AuditEvent::key_event(
                            &child.id,
                            child.key_type,
                            child.state,
                            AuditAction::HierarchyViolation {
                                parent_id: parent_id.as_str().to_string(),
                                parent_state: "Revoked".into(),
                                child_id: child.id.as_str().to_string(),
                            },
                        ));
                        suspended += 1;
                        queue.push(child.id.clone()); // cascade to grandchildren
                    }
                    Err(e) => {
                        errors.push((child.id.clone(), e.to_string()));
                    }
                }
            }
        }

        Ok((1, suspended, errors))
    }

    pub async fn expire(&self, id: &KeyId) -> Result<ExpirationSource, ExpireError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await.map_err(ExpireError)?;
        let observed = meta.clone();
        let decision = self.check_expiration(&meta);

        match decision {
            ExpirationDecision::Required { reason, source } => {
                meta.state = KeyState::Expired;
                meta.updated_at = Timestamp::now();
                self.storage
                    .compare_and_put(&observed, &meta)
                    .map_err(ExpireError)?;
                self.audit.record(AuditEvent::key_event(
                    id,
                    meta.key_type,
                    meta.state,
                    AuditAction::KeyExpired { reason },
                ));
                Ok(source)
            }
            _ => Err(ExpireError(KeystoreError::InvalidTransition {
                id: id.clone(),
                from: meta.state,
                to: KeyState::Expired,
            })),
        }
    }

    pub async fn destroy(&self, id: &KeyId) -> Result<(), LifecycleError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self.get(id).await.map_err(LifecycleError)?;
        if meta.destruction_schedules.values().any(|job| {
            matches!(
                job.status,
                VersionDestructionStatus::AwaitingApproval | VersionDestructionStatus::Approved
            )
        }) {
            return Err(LifecycleError(KeystoreError::PolicyViolation(
                "version destruction is pending".into(),
            )));
        }

        if !meta.state.can_transition_to(KeyState::Destroyed) {
            return Err(LifecycleError(KeystoreError::InvalidTransition {
                id: id.clone(),
                from: meta.state,
                to: KeyState::Destroyed,
            }));
        }

        for version in &meta.versions {
            if !version.is_destroyed() {
                self.storage
                    .check_version_retention(id, version.version)
                    .map_err(LifecycleError)?;
            }
        }
        for version in &mut meta.versions {
            version.secret_key_material.zeroize_and_destroy();
            version.public_key_hex.zeroize();
            version.public_key_hex = String::from("DESTROYED");
        }

        meta.state = KeyState::Destroyed;
        meta.destroyed_at = Some(Timestamp::now());
        meta.updated_at = Timestamp::now();
        self.storage
            .destroy_key_metadata(&meta)
            .map_err(LifecycleError)?;
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyDestroyed,
        ));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Expiration checks
    // -----------------------------------------------------------------------

    pub async fn should_expire(&self, id: &KeyId) -> Result<ExpirationDecision, KeystoreError> {
        let meta = self.get(id).await?;
        Ok(self.check_expiration(&meta))
    }

    fn check_expiration(&self, meta: &KeyMetadata) -> ExpirationDecision {
        match meta.state {
            KeyState::Rotated => {
                if let Some(rotated_at) = meta.rotated_at {
                    let grace = self.grace_period_for(meta);
                    let elapsed = Timestamp::now().duration_since(rotated_at);
                    let grace_duration =
                        jiff::SignedDuration::try_from(grace).unwrap_or(jiff::SignedDuration::MAX);

                    if elapsed >= grace_duration {
                        return ExpirationDecision::Required {
                            reason: format!(
                                "rotated {}s ago, grace period {}s",
                                elapsed.as_secs(),
                                grace.as_secs()
                            ),
                            source: ExpirationSource::GracePeriodExpired,
                        };
                    }

                    let warn_secs = (grace.as_secs() as f64 * 0.9) as i64;
                    if elapsed.as_secs() >= warn_secs {
                        let remaining = grace_duration - elapsed;
                        return ExpirationDecision::Warning {
                            reason: "grace period expiring soon".to_string(),
                            remaining: remaining.try_into().unwrap_or(Duration::ZERO),
                            source: ExpirationSource::GracePeriodExpired,
                        };
                    }
                }
                ExpirationDecision::NotNeeded
            }

            KeyState::Active => {
                if let Some(max_lifetime) = self.max_lifetime_for(meta) {
                    if let Some(activated_at) = meta.activated_at {
                        let elapsed = Timestamp::now().duration_since(activated_at);
                        let lifetime = jiff::SignedDuration::try_from(max_lifetime)
                            .unwrap_or(jiff::SignedDuration::MAX);

                        if elapsed >= lifetime {
                            return ExpirationDecision::Required {
                                reason: format!(
                                    "active for {}s, max lifetime {}s",
                                    elapsed.as_secs(),
                                    max_lifetime.as_secs()
                                ),
                                source: ExpirationSource::MaxLifetimeExceeded,
                            };
                        }

                        let warn_secs = (max_lifetime.as_secs() as f64 * 0.9) as i64;
                        if elapsed.as_secs() >= warn_secs {
                            let remaining = lifetime - elapsed;
                            return ExpirationDecision::Warning {
                                reason: "max lifetime expiring soon".to_string(),
                                remaining: remaining.try_into().unwrap_or(Duration::ZERO),
                                source: ExpirationSource::MaxLifetimeExceeded,
                            };
                        }
                    }
                }
                ExpirationDecision::NotNeeded
            }

            _ => ExpirationDecision::NotNeeded,
        }
    }

    pub async fn expire_due_keys(&self) -> Result<ExpirationReport, KeystoreError> {
        let mut report = ExpirationReport::default();

        let rotated = self.storage.list_by_state(KeyState::Rotated)?;
        for meta in &rotated {
            match self.check_expiration(meta) {
                ExpirationDecision::Required { .. } => match self.expire(&meta.id).await {
                    Ok(src) => report.expired.push((meta.id.clone(), src)),
                    Err(e) => report.failed.push((meta.id.clone(), e.to_string())),
                },
                ExpirationDecision::Warning {
                    reason, remaining, ..
                } => {
                    report.warnings.push((meta.id.clone(), reason, remaining));
                }
                ExpirationDecision::NotNeeded => {
                    report.skipped += 1;
                }
            }
        }

        let active = self.storage.list_by_state(KeyState::Active)?;
        for meta in &active {
            match self.check_expiration(meta) {
                ExpirationDecision::Required { .. } => match self.expire(&meta.id).await {
                    Ok(src) => report.expired.push((meta.id.clone(), src)),
                    Err(e) => report.failed.push((meta.id.clone(), e.to_string())),
                },
                ExpirationDecision::Warning {
                    reason, remaining, ..
                } => {
                    report.warnings.push((meta.id.clone(), reason, remaining));
                }
                ExpirationDecision::NotNeeded => {
                    report.skipped += 1;
                }
            }
        }

        self.audit
            .record(AuditEvent::system_event(AuditAction::ExpirationCheckRun {
                expired_count: report.expired.len(),
                warning_count: report.warnings.len(),
            }));

        Ok(report)
    }

    // -----------------------------------------------------------------------
    // Policy evaluation
    // -----------------------------------------------------------------------

    pub async fn evaluate_policy(
        &self,
        id: &KeyId,
    ) -> Result<policy::PolicyVerdict, KeystoreError> {
        let meta = self.get(id).await?;
        let policy = match &meta.policy_id {
            Some(pid) => self
                .policies
                .get(pid.as_str())
                .ok_or_else(|| KeystoreError::PolicyNotFound(pid.as_str().to_string()))?,
            None => return Ok(policy::PolicyVerdict::Compliant),
        };

        let verdict = policy::evaluate(policy, &meta);
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::PolicyEvaluated {
                verdict: format!("{:?}", verdict),
            },
        ));
        Ok(verdict)
    }

    pub async fn check_rotation_due(&self) -> Result<Vec<(KeyId, String)>, KeystoreError> {
        let active = self.storage.list_by_state(KeyState::Active)?;
        let mut due = Vec::new();

        for meta in active {
            if let Some(pid) = &meta.policy_id {
                if let Some(policy) = self.policies.get(pid.as_str()) {
                    let verdict = policy::evaluate(policy, &meta);
                    if let Some(reason) = verdict.rotation_reason() {
                        due.push((meta.id.clone(), reason));
                    }
                }
            }
        }
        Ok(due)
    }
}
