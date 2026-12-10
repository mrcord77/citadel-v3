//! Independent retention registry and immutable public retirement publication.
use super::*;
use crate::retirement::{
    self as model, RetainedReference, RetentionChange, RetentionInventory, RetirementRequest,
};
use jiff::Timestamp;

fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn valid_inventory(inventory: &RetentionInventory) -> bool {
    model::identifier(&inventory.inventory_id)
        && inventory.scope == "native-v1-declared-references"
        && inventory.declared_complete
        && model::identifier(&inventory.enrolled_by)
        && inventory.revision > 0
        && inventory.references.iter().all(|(id, reference)| {
            model::identifier(id)
                && reference.reference_id == *id
                && model::digest(&reference.content_sha256)
                && model::identifier(&reference.created_by)
                && reference.created_revision > 1
                && reference.created_revision <= inventory.revision
                && reference.key_versions.iter().all(|number| *number > 0)
                && reference
                    .key_versions
                    .windows(2)
                    .all(|pair| pair[0] < pair[1])
                && if reference.active {
                    reference.released_revision.is_none()
                        && reference.released_by.is_none()
                        && reference.release_evidence_sha256.is_none()
                } else {
                    reference.released_revision.is_some_and(|revision| {
                        revision > reference.created_revision && revision <= inventory.revision
                    }) && reference
                        .released_by
                        .as_deref()
                        .is_some_and(model::identifier)
                        && reference
                            .release_evidence_sha256
                            .as_deref()
                            .is_some_and(model::digest)
                }
        })
}

pub(super) fn validate_checkpoint(checkpoint: &Checkpoint) -> io::Result<()> {
    if checkpoint
        .retention_inventories
        .iter()
        .any(|(id, inventory)| !model::canonical_id(id) || !valid_inventory(inventory))
    {
        return Err(invalid("invalid retained dependency registry"));
    }
    for (id, metadata) in &checkpoint.native_retirements {
        let receipt = metadata
            .retirement
            .as_ref()
            .ok_or_else(|| invalid("retirement receipt missing"))?;
        let inventory = checkpoint
            .retention_inventories
            .get(id)
            .ok_or_else(|| invalid("retirement inventory missing"))?;
        let mut versions = BTreeSet::new();
        if id != metadata.id.as_str()
            || !model::canonical_id(id)
            || receipt.key_id != metadata.id
            || receipt.key_type != metadata.key_type
            || !model::canonical_id(receipt.domain_id.as_str())
            || !model::identifier(&receipt.operation_id)
            || !model::identifier(&receipt.actor_key_id)
            || !model::digest(&receipt.prior_metadata_sha256)
            || inventory.inventory_id != receipt.inventory_id
            || inventory.revision != receipt.inventory_revision
            || inventory
                .references
                .values()
                .any(|reference| reference.active)
            || metadata.primary_revision != receipt.result_primary_revision
            || receipt.expected_primary_revision.checked_add(1)
                != Some(receipt.result_primary_revision)
            || metadata.updated_at != receipt.retired_at
            || metadata.name != "retired"
            || !metadata.tags.is_empty()
            || metadata.policy_id.is_some()
            || !model::native_leaf(metadata)
            || metadata.state != KeyState::Destroyed
            || metadata.versions.is_empty()
            || metadata.versions.iter().any(|version| {
                version.version == 0
                    || !versions.insert(version.version)
                    || !version.is_destroyed()
                    || !version.disabled
                    || version.public_key_hex != "DESTROYED"
                    || version.wrapping_key_id.is_some()
                    || version.wrapping_key_version.is_some()
                    || version.wrap_nonce_hex.is_some()
                    || version.wrapping_mode.is_some()
            })
            || !versions.contains(&metadata.current_version)
        {
            return Err(invalid("invalid immutable retirement tombstone"));
        }
    }
    Ok(())
}

impl Revocations {
    pub(crate) fn key_retention(
        &self,
        id: &crate::KeyId,
    ) -> io::Result<Option<RetentionInventory>> {
        let _guard = self.lock(false)?;
        let checkpoint = self.checkpoint()?;
        self.checked(&checkpoint)?;
        Ok(checkpoint.retention_inventories.get(id.as_str()).cloned())
    }

    pub(crate) fn change_key_retention(
        &self,
        id: &crate::KeyId,
        change: &RetentionChange,
        actor: &str,
        now: Timestamp,
    ) -> io::Result<RetentionInventory> {
        if !model::canonical_id(id.as_str()) || !model::identifier(actor) {
            return Err(denied("invalid retention identity"));
        }
        let _guard = self.lock(true)?;
        let mut checkpoint = self.checkpoint()?;
        self.checked(&checkpoint)?;
        if checkpoint.native_retirements.contains_key(id.as_str()) {
            return Err(denied("retired identity is immutable"));
        }
        let mut inventory = match change {
            RetentionChange::Enroll {
                inventory_id,
                declared_complete,
            } => {
                if !model::identifier(inventory_id) || !declared_complete {
                    return Err(denied("complete declared inventory required"));
                }
                if let Some(existing) = checkpoint.retention_inventories.get(id.as_str()) {
                    if existing.inventory_id == *inventory_id && existing.enrolled_by == actor {
                        return Ok(existing.clone());
                    }
                    return Err(denied("retention inventory already enrolled"));
                }
                RetentionInventory {
                    inventory_id: inventory_id.clone(),
                    scope: "native-v1-declared-references".into(),
                    declared_complete: true,
                    enrolled_by: actor.into(),
                    enrolled_at: now,
                    revision: 1,
                    references: BTreeMap::new(),
                }
            }
            _ => checkpoint
                .retention_inventories
                .get(id.as_str())
                .cloned()
                .ok_or_else(|| denied("retention inventory is unknown"))?,
        };
        match change {
            RetentionChange::Enroll { .. } => {}
            RetentionChange::Retain {
                reference_id,
                kind,
                content_sha256,
                key_versions,
                expected_revision,
            } => {
                let mut key_versions = key_versions.clone();
                key_versions.sort_unstable();
                if !model::identifier(reference_id)
                    || !model::digest(content_sha256)
                    || key_versions.iter().any(|number| *number == 0)
                    || key_versions.windows(2).any(|pair| pair[0] == pair[1])
                {
                    return Err(denied("invalid retained reference"));
                }
                if let Some(existing) = inventory.references.get(reference_id) {
                    if existing.active
                        && existing.kind == *kind
                        && existing.content_sha256 == *content_sha256
                        && existing.key_versions == key_versions
                        && existing.created_by == actor
                        && expected_revision.checked_add(1) == Some(existing.created_revision)
                    {
                        return Ok(inventory);
                    }
                    return Err(denied("reference identity already used"));
                }
                if inventory.revision != *expected_revision || inventory.references.len() >= 10_000
                {
                    return Err(denied("retention revision conflict or registry full"));
                }
                inventory.revision = inventory
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| invalid("retention revision exhausted"))?;
                inventory.references.insert(
                    reference_id.clone(),
                    RetainedReference {
                        reference_id: reference_id.clone(),
                        kind: kind.clone(),
                        content_sha256: content_sha256.clone(),
                        key_versions,
                        active: true,
                        created_revision: inventory.revision,
                        created_by: actor.into(),
                        released_revision: None,
                        released_by: None,
                        release_evidence_sha256: None,
                    },
                );
            }
            RetentionChange::Release {
                reference_id,
                evidence_sha256,
                expected_revision,
            } => {
                if !model::identifier(reference_id) || !model::digest(evidence_sha256) {
                    return Err(denied("invalid retention release evidence"));
                }
                let reference = inventory
                    .references
                    .get_mut(reference_id)
                    .ok_or_else(|| denied("retained reference unavailable"))?;
                if !reference.active {
                    if reference.release_evidence_sha256.as_deref() == Some(evidence_sha256)
                        && reference.released_by.as_deref() == Some(actor)
                        && expected_revision.checked_add(1) == reference.released_revision
                    {
                        return Ok(inventory);
                    }
                    return Err(denied("retained release identity conflict"));
                }
                if inventory.revision != *expected_revision {
                    return Err(denied("retention revision conflict"));
                }
                inventory.revision = inventory
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| invalid("retention revision exhausted"))?;
                reference.active = false;
                reference.released_revision = Some(inventory.revision);
                reference.released_by = Some(actor.into());
                reference.release_evidence_sha256 = Some(evidence_sha256.clone());
            }
        }
        checkpoint
            .retention_inventories
            .insert(id.to_string(), inventory.clone());
        validate_checkpoint(&checkpoint)?;
        self.write_checkpoint(&checkpoint, false)?;
        Ok(inventory)
    }

    pub(crate) fn retain_retirement(
        &self,
        original: &KeyMetadata,
        request: &RetirementRequest,
        now: Timestamp,
    ) -> io::Result<KeyMetadata> {
        if !model::identifier(&request.operation_id)
            || !model::identifier(&request.actor_key_id)
            || !model::canonical_id(request.domain_id.as_str())
            || !model::canonical_id(original.id.as_str())
        {
            return Err(denied("invalid retirement identity"));
        }
        let _guard = self.lock(true)?;
        let mut checkpoint = self.checkpoint()?;
        let history = self.checked(&checkpoint)?;
        if let Some(existing) = checkpoint.native_retirements.get(original.id.as_str()) {
            let prior = existing
                .retirement
                .as_ref()
                .ok_or_else(|| invalid("retirement receipt missing"))?;
            if prior.operation_id == request.operation_id
                && prior.actor_key_id == request.actor_key_id
                && prior.expected_primary_revision == request.expected_primary_revision
                && prior.inventory_revision == request.inventory_revision
                && prior.domain_id == request.domain_id
            {
                return Ok(existing.clone());
            }
            return Err(denied("retirement identity already used"));
        }
        if history.terminal.get(original.id.as_str()) != Some(&KeyState::Destroyed)
            || original.state != KeyState::Destroyed
            || original.versions.is_empty()
            || original
                .versions
                .iter()
                .any(|version| !version.is_destroyed())
            || !model::native_leaf(original)
            || original.primary_revision != request.expected_primary_revision
        {
            return Err(denied("existing native destruction denial required"));
        }
        let inventory = checkpoint
            .retention_inventories
            .get(original.id.as_str())
            .ok_or_else(|| denied("retention inventory is unknown"))?;
        if !inventory.declared_complete
            || inventory.revision != request.inventory_revision
            || inventory
                .references
                .values()
                .any(|reference| reference.active)
        {
            return Err(denied(
                "retained dependency or inventory revision blocks retirement",
            ));
        }
        let mut tombstone = original.clone();
        let result_revision = original
            .primary_revision
            .checked_add(1)
            .ok_or_else(|| invalid("primary revision exhausted"))?;
        tombstone.retirement = Some(crate::retirement::KeyRetirement {
            key_id: original.id.clone(),
            key_type: original.key_type,
            domain_id: request.domain_id.clone(),
            operation_id: request.operation_id.clone(),
            actor_key_id: request.actor_key_id.clone(),
            retired_at: now,
            inventory_id: inventory.inventory_id.clone(),
            inventory_revision: inventory.revision,
            expected_primary_revision: request.expected_primary_revision,
            result_primary_revision: result_revision,
            prior_metadata_sha256: model::metadata_digest(original)?,
        });
        tombstone.name = "retired".into();
        tombstone.tags.clear();
        tombstone.policy_id = None;
        tombstone.primary_revision = result_revision;
        tombstone.updated_at = now;
        for version in &mut tombstone.versions {
            version.disabled = true;
            version.public_key_hex = "DESTROYED".into();
            version.wrapping_key_id = None;
            version.wrapping_key_version = None;
            version.wrap_nonce_hex = None;
            version.wrapping_mode = None;
        }
        checkpoint
            .native_retirements
            .insert(original.id.to_string(), tombstone.clone());
        validate_checkpoint(&checkpoint)?;
        // This immutable public record is independently durable before any
        // mutable metadata compaction. A stale/missing file cannot reissue it.
        self.write_checkpoint(&checkpoint, false)?;
        Ok(tombstone)
    }
}

impl History {
    pub(crate) fn retired_key(&self, id: &crate::KeyId) -> Option<&KeyMetadata> {
        self.retirements.get(id.as_str())
    }
    pub(crate) fn retired_keys(&self) -> impl Iterator<Item = &KeyMetadata> {
        self.retirements.values()
    }
}
/// A new denial may not destroy a version still covered by a declared reference.
/// Already-destroyed material can continue to publish its immutable metadata.
pub(super) fn blocks_new_destruction(
    checkpoint: &Checkpoint,
    history: &History,
    key: &KeyMetadata,
) -> bool {
    if history.terminal.get(key.id.as_str()) == Some(&KeyState::Destroyed) {
        return false;
    }
    let Some(inventory) = checkpoint.retention_inventories.get(key.id.as_str()) else {
        return false;
    };
    let previously_destroyed = history.destroyed_versions.get(key.id.as_str());
    let newly_destroyed: BTreeSet<_> = key
        .versions
        .iter()
        .filter(|version| {
            version.is_destroyed()
                && !previously_destroyed.is_some_and(|versions| versions.contains(&version.version))
        })
        .map(|version| version.version)
        .collect();
    !newly_destroyed.is_empty()
        && inventory.references.values().any(|reference| {
            reference.active
                && (reference.key_versions.is_empty()
                    || reference
                        .key_versions
                        .iter()
                        .any(|version| newly_destroyed.contains(version)))
        })
}
