//! Trusted control-plane operations over retained references and native tombstones.
use super::*;
use crate::retirement::{KeyRetirement, RetentionChange, RetentionInventory, RetirementRequest};

impl Keystore {
    pub async fn retention_inventory(
        &self,
        id: &KeyId,
    ) -> Result<Option<RetentionInventory>, KeystoreError> {
        self.get(id).await?;
        self.storage.retention_inventory(id)
    }

    pub async fn change_retention_inventory(
        &self,
        id: &KeyId,
        change: &RetentionChange,
        actor: &str,
    ) -> Result<RetentionInventory, KeystoreError> {
        let _guard = self.lock_mutation(id).await;
        self.audit_health()
            .map_err(|error| KeystoreError::StorageError(error.to_string()))?;
        let metadata = self.get(id).await?;
        if metadata.retirement.is_some() {
            return Err(KeystoreError::PolicyViolation(
                "retired identity is immutable".into(),
            ));
        }
        if let RetentionChange::Retain { key_versions, .. } = change {
            if key_versions
                .iter()
                .any(|version| metadata.get_version(*version).is_none())
            {
                return Err(KeystoreError::PolicyViolation(
                    "retained reference names an unavailable version".into(),
                ));
            }
        }
        let inventory =
            self.storage
                .change_retention_inventory(id, change, actor, Timestamp::now())?;
        self.audit.record(AuditEvent::key_event(
            id,
            metadata.key_type,
            metadata.state,
            AuditAction::RetentionInventoryChanged {
                inventory_revision: inventory.revision,
                actor_key_id: actor.into(),
            },
        ));
        self.audit_health()
            .map_err(|error| KeystoreError::StorageError(error.to_string()))?;
        Ok(inventory)
    }

    /// Retire only already-destroyed native leaf metadata. The caller authorizes
    /// current management, fences all writers, and serializes named bindings.
    pub async fn retire_key_metadata(
        &self,
        id: &KeyId,
        operation: &str,
        expected_revision: u64,
        inventory_revision: u64,
        actor: &str,
    ) -> Result<KeyRetirement, KeystoreError> {
        let _guard = self.lock_mutation(id).await;
        self.audit_health()
            .map_err(|error| KeystoreError::StorageError(error.to_string()))?;
        let metadata = self.get(id).await?;
        if !crate::retirement::native_leaf(&metadata) || self.live_provider(id).is_some() {
            return Err(KeystoreError::PolicyViolation(
                "native leaf retirement profile required".into(),
            ));
        }
        if metadata.state != KeyState::Destroyed
            || metadata.versions.is_empty()
            || metadata
                .versions
                .iter()
                .any(|version| !version.is_destroyed())
        {
            return Err(KeystoreError::PolicyViolation(
                "key material must already be destroyed".into(),
            ));
        }
        let domain = self.resolve_domain_for_key(id).await?;
        let request = RetirementRequest {
            operation_id: operation.into(),
            actor_key_id: actor.into(),
            domain_id: domain,
            expected_primary_revision: expected_revision,
            inventory_revision,
        };
        let compacted = self
            .storage
            .retire_metadata(&metadata, &request, Timestamp::now())?;
        let receipt = compacted
            .retirement
            .ok_or_else(|| KeystoreError::StorageError("retirement receipt missing".into()))?;
        self.audit.record(AuditEvent::key_event(
            id,
            metadata.key_type,
            KeyState::Destroyed,
            AuditAction::KeyMetadataRetired {
                operation_id: receipt.operation_id.clone(),
                actor_key_id: actor.into(),
                inventory_revision,
            },
        ));
        self.audit_health()
            .map_err(|error| KeystoreError::StorageError(error.to_string()))?;
        Ok(receipt)
    }
}

#[cfg(test)]
#[path = "retirement_tests.rs"]
mod tests;
