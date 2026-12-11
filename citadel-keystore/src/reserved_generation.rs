//! Durable identities for the bounded native DEK creation profile.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreationSpec {
    pub name: String,
    pub parent_key: String,
    pub policy_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreationReservation<Request = CreationSpec> {
    pub key_id: String,
    pub principal: String,
    pub request: Request,
    pub ready: bool,
}
/// The original untagged request remains the on-disk representation for the default suite.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum NativeCreationRequest {
    Default(CreationSpec),
    P384 {
        p384_mlkem1024: CreationSpec,
    },
    Mac {
        mac: CreationSpec,
        algorithm: MacAlgorithm,
    },
}

impl AsRef<CreationSpec> for CreationSpec {
    fn as_ref(&self) -> &CreationSpec {
        self
    }
}

impl AsRef<CreationSpec> for NativeCreationRequest {
    fn as_ref(&self) -> &CreationSpec {
        match self {
            Self::Default(spec)
            | Self::Mac { mac: spec, .. }
            | Self::P384 {
                p384_mlkem1024: spec,
            } => spec,
        }
    }
}

impl NativeCreationRequest {
    pub fn key_type(&self) -> KeyType {
        match self {
            Self::Mac { .. } => KeyType::Mac,
            Self::Default(_) | Self::P384 { .. } => KeyType::DataEncrypting,
        }
    }
    fn mac_algorithm(&self) -> Option<MacAlgorithm> {
        match self {
            Self::Mac { algorithm, .. } => Some(*algorithm),
            _ => None,
        }
    }
    pub fn matches(&self, key: &KeyMetadata) -> bool {
        let spec = self.as_ref();
        key.key_type == self.key_type()
            && ((key.retirement.is_some() && key.state == KeyState::Destroyed)
                || (key.name == spec.name
                    && key.parent_id.as_ref().map(KeyId::as_str) == Some(spec.parent_key.as_str())
                    && key.policy_id.as_ref().map(PolicyId::as_str) == spec.policy_id.as_deref()
                    && key.versions.first().is_some_and(|version| match self {
                        Self::Mac { algorithm, .. } => {
                            version.mac_algorithm.unwrap_or_default() == *algorithm
                                && version.record_suite.is_none()
                        }
                        Self::Default(_) => matches!(
                            version.record_suite.unwrap_or_default(),
                            RecordSuite::X25519
                        ),
                        Self::P384 { .. } => {
                            matches!(version.record_suite, Some(RecordSuite::P384))
                        }
                    })))
    }
    fn suite(&self) -> Option<RecordSuite> {
        match self {
            Self::Default(_) | Self::Mac { .. } => None,
            Self::P384 { .. } => Some(RecordSuite::P384),
        }
    }
}

fn native_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn reservation_index(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl CreationSpec {
    pub fn valid(&self) -> bool {
        !self.name.is_empty()
            && self.name.len() <= 256
            && native_id(&self.parent_key)
            && self
                .policy_id
                .as_ref()
                .is_none_or(|id| !id.is_empty() && id.len() <= 128)
    }
    pub fn matches(&self, key: &KeyMetadata) -> bool {
        key.key_type == KeyType::DataEncrypting
            && ((key.retirement.is_some() && key.state == KeyState::Destroyed)
                || (key.name == self.name
                    && key.parent_id.as_ref().map(KeyId::as_str) == Some(self.parent_key.as_str())
                    && key.policy_id.as_ref().map(PolicyId::as_str) == self.policy_id.as_deref()))
    }
}
impl<Request: AsRef<CreationSpec>> CreationReservation<Request> {
    pub fn valid(&self) -> bool {
        native_id(&self.key_id)
            && !self.principal.is_empty()
            && self.principal.len() <= 128
            && self.request.as_ref().valid()
    }
}
impl Keystore {
    /// Resume a durably reserved native default-suite DEK. The caller must retain
    /// the principal/request reservation first and reauthorize before result delivery.
    pub async fn provision_reserved_dek(
        &self,
        id: KeyId,
        spec: &CreationSpec,
        reservation: &str,
    ) -> Result<KeyId, GenerateError> {
        self.provision_reserved_native_key(
            id,
            &NativeCreationRequest::Default(spec.clone()),
            reservation,
        )
        .await
    }

    pub async fn provision_reserved_native_key(
        &self,
        id: KeyId,
        request: &NativeCreationRequest,
        reservation: &str,
    ) -> Result<KeyId, GenerateError> {
        let spec = request.as_ref();
        if !native_id(id.as_str())
            || !spec.valid()
            || !reservation_index(reservation)
            || self.device_root.is_some()
            || self.master_key.is_none()
        {
            return Err(GenerateError(KeystoreError::PolicyViolation(
                "unsupported reserved creation profile".into(),
            )));
        }
        let _guard = self.lock_mutation(&id).await;
        self.audit_health()
            .map_err(|e| GenerateError(KeystoreError::StorageError(e.to_string())))?;
        let parent = KeyId::new(&spec.parent_key);
        let parent_meta = self.get(&parent).await.map_err(GenerateError)?;
        if parent_meta.key_type != KeyType::KeyEncrypting
            || parent_meta.state != KeyState::Active
            || self.live_provider(&parent).is_some()
            || parent_meta
                .versions
                .iter()
                .any(|v| matches!(v.secret_key_material, SecretKeyMaterial::LiveKek(_)))
        {
            return Err(GenerateError(KeystoreError::PolicyViolation(
                "reserved creation parent unavailable".into(),
            )));
        }
        let existing = self.storage.get(&id).map_err(GenerateError)?;
        let recovered_existing = existing.is_some();
        if let Some(metadata) = existing {
            self.check_custody_metadata(&metadata)
                .map_err(GenerateError)?;
            if !request.matches(&metadata)
                || metadata.retirement.is_some()
                || !matches!(metadata.state, KeyState::Pending | KeyState::Active)
                || metadata.versions.first().is_none_or(|v| v.is_destroyed())
            {
                return Err(GenerateError(KeystoreError::PolicyViolation(
                    "reserved creation identity unavailable".into(),
                )));
            }
        } else {
            self.generate_with_parameters(
                GenerationIdentity {
                    id: id.clone(),
                    name: spec.name.clone(),
                },
                request.key_type(),
                spec.policy_id.as_ref().map(PolicyId::new),
                Some(parent),
                request.suite(),
                request.mac_algorithm(),
            )
            .await?;
        }
        let meta = self.get(&id).await.map_err(GenerateError)?;
        self.record_required_operation(AuditEvent::key_event(
            &id,
            meta.key_type,
            meta.state,
            AuditAction::KeyCreationConfirmed {
                reservation: reservation.into(),
                recovered_existing,
            },
        ))
        .map_err(GenerateError)?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InMemoryAuditSink, InMemoryBackend};
    async fn fixture() -> (Keystore, KeyId) {
        let ks = Keystore::with_master_key(
            Arc::new(InMemoryBackend::new()),
            Arc::new(InMemoryAuditSink::new()),
            [0x42; 32],
        );
        let mut parent = None;
        for kind in [KeyType::Root, KeyType::Domain, KeyType::KeyEncrypting] {
            let id = ks
                .generate("reservation-parent", kind, None, parent)
                .await
                .unwrap();
            ks.activate(&id).await.unwrap();
            parent = Some(id);
        }
        (ks, parent.unwrap())
    }
    #[tokio::test]
    async fn reserved_dek_retries_preserve_real_material_and_withdrawal() {
        let (ks, parent) = fixture().await;
        let id = KeyId::generate();
        let spec = CreationSpec {
            name: "invoice".into(),
            parent_key: parent.to_string(),
            policy_id: None,
        };
        let operation = "31".repeat(32);
        let (a, b) = tokio::join!(
            ks.provision_reserved_dek(id.clone(), &spec, &operation),
            ks.provision_reserved_dek(id.clone(), &spec, &operation)
        );
        assert_eq!(a.unwrap(), id);
        assert_eq!(b.unwrap(), id);
        let before = serde_json::to_value(&ks.get(&id).await.unwrap().versions).unwrap();
        let mut changed = spec.clone();
        changed.name = "other".into();
        assert!(ks
            .provision_reserved_dek(id.clone(), &changed, &operation)
            .await
            .is_err());
        assert_eq!(
            serde_json::to_value(&ks.get(&id).await.unwrap().versions).unwrap(),
            before
        );
        ks.activate(&id).await.unwrap();
        let aad = Aad::raw(b"billing");
        let context = Context::raw(b"reservation");
        let purpose = CiphertextPurpose::StoredRecordV1("invoice");
        let ciphertext = ks
            .encrypt_for(&id, b"invoice\0\xffUSD", &aad, &context, purpose)
            .await
            .unwrap();
        assert_eq!(
            ks.provision_reserved_dek(id.clone(), &spec, &operation)
                .await
                .unwrap(),
            id
        );
        assert_eq!(
            ks.decrypt_for(&ciphertext, &aad, &context, purpose)
                .await
                .unwrap(),
            b"invoice\0\xffUSD"
        );
        assert_eq!(
            serde_json::to_value(&ks.get(&id).await.unwrap().versions).unwrap(),
            before
        );
        ks.revoke(&id, "withdrawal").await.unwrap();
        assert!(ks
            .provision_reserved_dek(id.clone(), &spec, &operation)
            .await
            .is_err());
        ks.destroy(&id).await.unwrap();
        assert!(ks
            .provision_reserved_dek(id.clone(), &spec, &operation)
            .await
            .is_err());
        assert!(ks.get(&id).await.unwrap().versions[0].is_destroyed());
    }
    #[tokio::test]
    async fn required_generation_audit_failure_resumes_without_replacement() {
        struct AppendFailure;
        impl AuditSinkSync for AppendFailure {
            fn record(&self, _: AuditEvent) {}
            fn try_record(&self, _: AuditEvent) -> std::io::Result<()> {
                Err(std::io::Error::other("injected generation audit failure"))
            }
        }
        let (mut ks, parent) = fixture().await;
        let id = KeyId::generate();
        let spec = CreationSpec {
            name: "audit-loss".into(),
            parent_key: parent.to_string(),
            policy_id: None,
        };
        let operation = "42".repeat(32);
        ks.audit = Arc::new(AppendFailure);
        assert!(ks
            .provision_reserved_dek(id.clone(), &spec, &operation)
            .await
            .is_err());
        let before = serde_json::to_value(&ks.get(&id).await.unwrap().versions).unwrap();
        let audit = Arc::new(InMemoryAuditSink::new());
        ks.audit = audit.clone();
        assert_eq!(
            ks.provision_reserved_dek(id.clone(), &spec, &operation)
                .await
                .unwrap(),
            id
        );
        assert_eq!(
            serde_json::to_value(&ks.get(&id).await.unwrap().versions).unwrap(),
            before
        );
        assert!(audit.events().await.iter().any(|event| matches!(
            event.action,
            AuditAction::KeyCreationConfirmed {
                recovered_existing: true,
                ..
            }
        )));
    }
}
