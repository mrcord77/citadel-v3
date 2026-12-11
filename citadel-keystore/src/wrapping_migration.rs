use super::*;

impl Keystore {
    /// Offline single-writer operation. Commit all affected versions and the future
    /// rotation parent in one metadata replacement per child. Re-running skips committed children.
    pub async fn migrate_wrapping_parent(
        &self,
        source: &KeyId,
        destination: &KeyId,
        limit: usize,
    ) -> Result<(usize, usize), String> {
        for id in [source, destination] {
            if id.as_str().len() != 32
                || !id
                    .as_str()
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("expected a full canonical KEK ID".into());
            }
            let meta = self.get(id).await.map_err(|e| e.to_string())?;
            if meta.key_type != KeyType::KeyEncrypting || meta.state != KeyState::Active {
                return Err("both parents must be active KEKs".into());
            }
        }
        let domain = self
            .resolve_domain_for_key(source)
            .await
            .map_err(|e| e.to_string())?;
        if source == destination
            || domain
                != self
                    .resolve_domain_for_key(destination)
                    .await
                    .map_err(|e| e.to_string())?
        {
            return Err("parents must be distinct KEKs in the same domain".into());
        }
        let mut keys = self.list_keys().await.map_err(|e| e.to_string())?;
        keys.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        let mut moved = 0;
        let mut remaining = 0;
        for snapshot in keys {
            let _guard = self.lock_mutation(&snapshot.id).await;
            let mut key = self.get(&snapshot.id).await.map_err(|e| e.to_string())?;
            if matches!(key.state, KeyState::Destroyed | KeyState::Revoked) {
                continue;
            }
            let logical = key.parent_id.as_ref() == Some(source);
            if !logical
                && !key
                    .versions
                    .iter()
                    .any(|v| v.wrapping_key_id.as_deref() == Some(source.as_str()))
            {
                continue;
            }
            if moved >= limit {
                remaining += 1;
                continue;
            }
            if !matches!(
                key.key_type,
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
                    | KeyType::HybridIdentity
                    | KeyType::Mac
                    | KeyType::Symmetric
                    | KeyType::RawAes128Gcm
                    | KeyType::RawAes256Gcm
            ) || self
                .resolve_domain_for_key(&key.id)
                .await
                .map_err(|e| e.to_string())?
                != domain
            {
                return Err(format!(
                    "unsupported child or domain mismatch for {}",
                    key.id
                ));
            }
            let mut target_version = None;
            for version in &mut key.versions {
                let parent = version.wrapping_key_id.as_deref();
                if parent != Some(source.as_str()) {
                    if logical && parent == Some(destination.as_str()) {
                        self.unwrap_key_version(&key.id, version, 0).await?;
                        target_version = version.wrapping_key_version;
                    } else if logical {
                        return Err(format!(
                            "unexpected wrapping parent for {} v{}",
                            key.id, version.version
                        ));
                    }
                    continue;
                }
                let secret = self.unwrap_key_version(&key.id, version, 0).await?;
                let (material, parent_id, parent_version) = self
                    .wrap_secret_key_for(&key.id, version.version, Some(destination), &secret)
                    .await?;
                version.wrap_nonce_hex = Self::extract_wrap_nonce(&material);
                version.wrapping_mode = self.device_wrapping_mode(&material);
                version.secret_key_material = material;
                version.wrapping_key_id = parent_id;
                version.wrapping_key_version = parent_version;
                let recovered = self.unwrap_key_version(&key.id, version, 0).await?;
                if !bool::from(subtle::ConstantTimeEq::ct_eq(
                    recovered.as_slice(),
                    secret.as_slice(),
                )) {
                    return Err("destination unwrap verification failed".into());
                }
                target_version = parent_version;
            }
            if logical {
                key.parent_id = Some(destination.clone());
            }
            key.updated_at = Timestamp::now();
            self.storage.put(&key).map_err(|e| e.to_string())?;
            self.audit.record(AuditEvent::key_event(
                &key.id,
                key.key_type,
                key.state,
                AuditAction::KeyRewrapped {
                    old_parent_id: Some(source.to_string()),
                    new_parent_id: Some(destination.to_string()),
                    new_parent_version: target_version,
                },
            ));
            moved += 1;
        }
        Ok((moved, remaining))
    }

    pub async fn rewrap(
        &self,
        id: &KeyId,
        new_parent_id: Option<&KeyId>,
    ) -> Result<(), RewrapError> {
        let _guard = self.lock_mutation(id).await;
        let mut meta = self
            .get(id)
            .await
            .map_err(|_| RewrapError(KeystoreError::KeyNotFound(id.clone())))?;

        // Get the current version's secret key bytes by walking the unwrap chain.
        let kv = meta
            .current_key_version()
            .ok_or_else(|| RewrapError(KeystoreError::KeyNotFound(id.clone())))?
            .clone();

        let old_parent_id = kv.wrapping_key_id.clone();
        // Use the rewrap-specific unwrap path that bypasses parent state checks.
        // We need the raw SK bytes even if the current parent is revoked —
        // the purpose of rewrap is to move the key under a healthy new parent.
        let sk_bytes = self
            .unwrap_key_version_for_rewrap(id, &kv)
            .await
            .map_err(|e| RewrapError(KeystoreError::StorageError(e)))?;

        // Determine new wrapping (either a parent KEK or the master key).
        // wrap_secret_key_for returns (SecretKeyMaterial, parent_key_id_str, parent_version).
        let (new_material, new_wk_id_str, new_wk_ver) = self
            .wrap_secret_key_for(id, kv.version, new_parent_id, &sk_bytes)
            .await
            .map_err(|e| RewrapError(KeystoreError::StorageError(e)))?;

        let new_wrap_nonce_hex = Self::extract_wrap_nonce(&new_material);

        // Update the current version's material in-place.
        let current_ver = meta.current_version;
        let ver_entry = meta
            .versions
            .iter_mut()
            .find(|v| v.version == current_ver)
            .ok_or_else(|| RewrapError(KeystoreError::KeyNotFound(id.clone())))?;

        ver_entry.wrapping_mode = self.device_wrapping_mode(&new_material);
        ver_entry.secret_key_material = new_material;
        ver_entry.wrapping_key_id = new_wk_id_str;
        ver_entry.wrapping_key_version = new_wk_ver;
        ver_entry.wrap_nonce_hex = new_wrap_nonce_hex;

        meta.updated_at = jiff::Timestamp::now();
        self.storage.put(&meta).map_err(RewrapError)?;

        // Audit the rewrap event.
        self.audit.record(AuditEvent::key_event(
            id,
            meta.key_type,
            meta.state,
            AuditAction::KeyRewrapped {
                old_parent_id: old_parent_id.clone(),
                new_parent_id: new_parent_id.map(|k| k.as_str().to_string()),
                new_parent_version: new_wk_ver,
            },
        ));

        tracing::info!(
            key_id = %id.as_str(),
            old_parent = ?old_parent_id,
            new_parent = ?new_parent_id.map(|k| k.as_str()),
            "key rewrapped under new parent"
        );

        Ok(())
    }
}
