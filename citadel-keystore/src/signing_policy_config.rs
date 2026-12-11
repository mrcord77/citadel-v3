// SPDX-License-Identifier: AGPL-3.0-or-later
//! Operator-owned startup policy definitions. This is configuration, not remote IAM.
use crate::{
    policy::KeyPolicy,
    types::{KeyType, PolicyId},
    Keystore,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
    time::Duration,
};

const MAX_BYTES: u64 = 65536;
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningPolicies {
    pub version: u32,
    pub policies: Vec<SigningPolicy>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningPolicy {
    pub id: String,
    pub name: String,
    pub applies_to: Vec<KeyType>,
    pub max_signatures: u64,
    pub max_age_seconds: Option<u64>,
}
impl SigningPolicies {
    pub fn validate(&self) -> Result<Vec<KeyPolicy>, String> {
        if self.version != 1 || self.policies.is_empty() || self.policies.len() > 64 {
            return Err("expected version 1 with 1..64 signing policies".into());
        }
        let mut seen = HashSet::new();
        self.policies.iter().map(|p| {
            if !p.id.starts_with("signing-") || p.id.len() > 96 || !p.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') || !seen.insert(&p.id) {
                return Err("policy IDs must be unique signing- prefixed lowercase slugs (up to 96 bytes)".into());
            }
            if p.name.is_empty() || p.name.len()>256 || p.name.chars().any(char::is_control) || p.max_signatures==0 || p.max_age_seconds==Some(0) || p.max_age_seconds.is_some_and(|n| n > 315576000) {
                return Err("invalid name, signature budget or maximum age (1..315576000 seconds)".into());
            }
            if p.applies_to.is_empty() || p.applies_to.len()>10 || p.applies_to.iter().enumerate().any(|(i,k)| p.applies_to[..i].contains(k) || !matches!(k, KeyType::Signing|KeyType::MlDsa87|KeyType::EcdsaP256|KeyType::EcdsaP384|KeyType::EcdsaSecp256k1|KeyType::Ed25519|KeyType::RsaPss3072Sha256|KeyType::RsaPkcs13072Sha256|KeyType::SlhDsaSha2128s)) {
                return Err("applies_to must contain distinct signing key types only".into());
            }
            Ok(KeyPolicy { id: PolicyId::new(&p.id), name:p.name.clone(), applies_to:p.applies_to.clone(), rotation_triggers:vec![], rotation_grace_period:Duration::ZERO, max_lifetime:p.max_age_seconds.map(Duration::from_secs), max_usage_count:Some(p.max_signatures), auto_rotate:false, min_versions_retained:1, enforce_cryptoperiod:p.max_age_seconds.is_some() })
        }).collect()
    }
}
/// Descriptor-first bounded regular-file read; do not follow a final symlink or block on a FIFO.
pub fn read(path: &Path) -> Result<SigningPolicies, String> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("signing policy open: {e}"))?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err("signing policy must be a bounded regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o022 != 0 {
            return Err("signing policy must not be group/world writable".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("signing policy exceeds size limit".into());
    }
    let config: SigningPolicies =
        serde_json::from_slice(&bytes).map_err(|e| format!("signing policy JSON: {e}"))?;
    config.validate()?;
    Ok(config)
}
/// Opt-in: absence preserves existing installations. Invalid configured policy aborts initialization.
pub fn load_configured(store: &mut Keystore) -> Result<(), String> {
    let Some(path) = std::env::var_os("CITADEL_SIGNING_POLICY_FILE") else {
        return Ok(());
    };
    let config = read(Path::new(&path))?;
    let policies = config.validate()?;
    if policies.iter().any(|p| store.get_policy(&p.id).is_some()) {
        return Err("signing policy ID already registered".into());
    }
    for policy in policies {
        store.register_policy(policy);
    }
    store
        .audit_health()
        .map_err(|e| format!("signing policy audit: {e}"))
}
/// Create a new owner-writable policy; never overwrite an existing file.
pub fn initialize(path: &Path, policy: SigningPolicy) -> Result<(), String> {
    let config = SigningPolicies {
        version: 1,
        policies: vec![policy],
    };
    config.validate()?;
    let bytes = serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("create signing policy: {e}"))?;
    file.write_all(&bytes)
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> SigningPolicies {
        SigningPolicies {
            version: 1,
            policies: vec![SigningPolicy {
                id: "signing-test".into(),
                name: "Test".into(),
                applies_to: vec![KeyType::Signing],
                max_signatures: 2,
                max_age_seconds: None,
            }],
        }
    }
    #[test]
    fn strict_validation() {
        let mut c = config();
        assert!(c.validate().is_ok());
        c.policies[0].applies_to.push(KeyType::DataEncrypting);
        assert!(c.validate().is_err());
        c = config();
        c.policies[0].max_signatures = 0;
        assert!(c.validate().is_err());
        c = config();
        c.policies[0].max_age_seconds = Some(u64::MAX);
        assert!(c.validate().is_err());
        assert!(serde_json::from_str::<SigningPolicies>(
            r#"{"version":1,"policies":[],"ignored":true}"#
        )
        .is_err());
    }
    #[test]
    fn no_clobber_and_regular_file() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("policy.json");
        initialize(&p, config().policies.remove(0)).unwrap();
        assert!(read(&p).is_ok());
        assert!(initialize(&p, config().policies.remove(0)).is_err());
        assert!(read(t.path()).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&p, t.path().join("link")).unwrap();
            assert!(read(&t.path().join("link")).is_err());
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(read(&p).is_err());
        }
    }
}
