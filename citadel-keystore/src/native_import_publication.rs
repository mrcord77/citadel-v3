//! Publication of retained import stages. Call only under a durable controller intent.
use super::*;
use crate::retirement::{RetainedReferenceKind, RetentionChange};

impl ImportRecipient {
    pub fn scope(&self) -> &ImportScope {
        &self.scope
    }
    pub fn expires_unix(&self) -> i64 {
        self.expires_unix
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled
    }
    pub fn is_staged(&self) -> bool {
        self.staged.is_some()
    }
}

impl Keystore {
    pub(super) async fn native_import_parent_binding(
        &self,
        scope: &ImportScope,
    ) -> Result<String, KeystoreError> {
        let parent = self.get(&KeyId::new(&scope.parent_id)).await?;
        if parent.key_type != KeyType::KeyEncrypting
            || parent.state != KeyState::Active
            || parent.retirement.is_some()
            || self.resolve_domain_for_key(&parent.id).await?.as_str() != scope.domain_id
        {
            return Err(denied());
        }
        let version = parent.current_key_version().ok_or_else(denied)?;
        if version.disabled || version.is_destroyed() {
            return Err(denied());
        }
        let policy = self.effective_policy_for(&parent);
        if parent.policy_id.is_some() && policy.is_none() {
            return Err(denied());
        }
        let bytes =
            serde_json::to_vec(&(version, &parent.policy_id, policy)).map_err(|_| denied())?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    pub(super) async fn check_native_import_parent(
        &self,
        job: &ImportRecipient,
    ) -> Result<(), KeystoreError> {
        if self.native_import_parent_binding(&job.scope).await? != job.parent_binding {
            return Err(denied());
        }
        Ok(())
    }

    /// Register the retained job before disclosing its descriptor. The operator
    /// must already have enrolled the parent's declared retention inventory.
    /// References intentionally remain held after cancellation/completion until
    /// backup-aware release by the normal retention authority.
    pub async fn retain_native_import(&self, job: &ImportRecipient) -> Result<(), KeystoreError> {
        self.check_native_import_parent(job).await?;
        let parent = KeyId::new(&job.scope.parent_id);
        let version = job
            .credential
            .as_ref()
            .or_else(|| job.staged.as_ref().map(|s| &s.version))
            .ok_or_else(denied)?;
        let number = version.wrapping_key_version.ok_or_else(denied)?;
        let inventory = self
            .retention_inventory(&parent)
            .await?
            .ok_or_else(denied)?;
        let reference = format!("native-import-{}", job.scope.job_id);
        let digest = hex::encode(Sha256::digest(job.descriptor()));
        // Use a stable controller actor; the authenticated issuer remains bound
        // byte-for-byte in the descriptor and publication audit.
        if let Some(retained) = inventory.references.get(&reference) {
            return if retained.active
                && retained.kind == RetainedReferenceKind::Metadata
                && retained.content_sha256 == digest
                && retained.key_versions == vec![number]
                && retained.created_by == "native-import-controller"
            {
                Ok(())
            } else {
                Err(denied())
            };
        }
        self.change_retention_inventory(
            &parent,
            &RetentionChange::Retain {
                reference_id: reference,
                kind: RetainedReferenceKind::Metadata,
                content_sha256: digest,
                key_versions: vec![number],
                expected_revision: inventory.revision,
            },
            "native-import-controller",
        )
        .await?;
        Ok(())
    }

    /// Verify the exact retained material, including on completed-result retries.
    /// Never regenerate a missing key after the controller recorded completion.
    pub async fn verify_native_import(
        &self,
        job: &ImportRecipient,
        scope: &ImportScope,
        name: &str,
    ) -> Result<KeyId, KeystoreError> {
        if job.cancelled || &job.scope != scope {
            return Err(denied());
        }
        self.check_native_import_parent(job).await?;
        let stage = job.staged.as_ref().ok_or_else(denied)?;
        let id = KeyId::new(&scope.key_id);
        let meta = self.get(&id).await?;
        if meta.key_type != KeyType::Symmetric
            || meta.state != KeyState::Active
            || meta.retirement.is_some()
            || meta.name != name
            || meta.parent_id != Some(KeyId::new(&scope.parent_id))
            || meta.policy_id != Some(PolicyId::new("default-managed-aes"))
            || meta.versions.len() != 1
            || meta.current_version != 1
            || serde_json::to_vec(&meta.versions[0]).map_err(|_| denied())?
                != serde_json::to_vec(&stage.version).map_err(|_| denied())?
        {
            return Err(denied());
        }
        self.unwrap_key_version(&id, &stage.version, 0)
            .await
            .map_err(|_| denied())?;
        Ok(id)
    }

    /// Controller must commit a non-cancellable publishing intent before calling.
    /// Audit is required BEFORE active metadata is inserted. Interrupted retries
    /// can only insert the same retained ciphertext, never generate material.
    pub async fn publish_native_import(
        &self,
        job: &ImportRecipient,
        scope: &ImportScope,
        name: &str,
    ) -> Result<KeyId, KeystoreError> {
        if job.cancelled
            || &job.scope != scope
            || name.is_empty()
            || name.len() > 256
            || Timestamp::now().as_second() >= job.expires_unix
        {
            return Err(denied());
        }
        let parent = KeyId::new(&scope.parent_id);
        let id = KeyId::new(&scope.key_id);
        // Distinct keys can share one mutex. A global order also prevents
        // concurrent publications from acquiring two stripes in opposite orders.
        let mut stripes = [self.mutation_stripe(&parent), self.mutation_stripe(&id)];
        stripes.sort_unstable();
        let _first = self.mutation_locks[stripes[0]].lock().await;
        let _second = if stripes[0] != stripes[1] {
            Some(self.mutation_locks[stripes[1]].lock().await)
        } else {
            None
        };
        if Timestamp::now().as_second() >= job.expires_unix {
            return Err(denied());
        }
        self.check_custody_inventory()?;
        self.check_native_import_parent(job).await?;
        self.audit_health().map_err(|_| denied())?;
        let stage = job.staged.as_ref().ok_or_else(denied)?;
        if self.storage.get(&id)?.is_some() {
            return self.verify_native_import(job, scope, name).await;
        }
        if self.live_provider(&id).is_some()
            || self.live_provider(&parent).is_some()
            || !self.has_root_custody()
            || self.device_root.is_some()
        {
            return Err(denied());
        }
        let secret = self
            .unwrap_key_version(&id, &stage.version, 0)
            .await
            .map_err(|_| denied())?;
        if secret.len() != 32 {
            return Err(denied());
        }
        let now = stage.version.created_at;
        let meta = KeyMetadata {
            id: id.clone(),
            name: name.into(),
            key_type: KeyType::Symmetric,
            state: KeyState::Active,
            policy_id: Some(PolicyId::new("default-managed-aes")),
            parent_id: Some(parent.clone()),
            created_at: now,
            updated_at: now,
            activated_at: Some(now),
            rotated_at: None,
            revoked_at: None,
            destroyed_at: None,
            versions: vec![stage.version.clone()],
            current_version: 1,
            primary_revision: 0,
            rotation_schedule: None,
            destruction_schedules: Default::default(),
            retirement: None,
            usage_count: 0,
            tags: HashMap::new(),
        };
        let policy = self.effective_policy_for(&meta).ok_or_else(denied)?;
        if !policy.applies_to.contains(&KeyType::Symmetric) {
            return Err(denied());
        }
        if Timestamp::now().as_second() >= job.expires_unix {
            return Err(denied());
        }
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::NativeImportPublicationAuthorized {
                job_id: scope.job_id.clone(),
                issuer_id: scope.issuer_id.clone(),
                packet_sha256: stage.packet_sha256.clone(),
            },
        ))?;
        // The required append can block. Expiry is checked again at the write
        // boundary without changing clocks or interpreting an audit as activation.
        if Timestamp::now().as_second() >= job.expires_unix {
            return Err(denied());
        }
        self.storage.put(&meta)?;
        Ok(id)
    }
}
