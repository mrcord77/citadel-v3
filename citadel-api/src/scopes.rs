//! Credential scope names, compatibility grants, and HTTP route requirements.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Scope {
    Read,
    Encrypt,
    #[serde(rename = "data-encrypt")]
    DataEncrypt,
    #[serde(rename = "data-decrypt")]
    DataDecrypt,
    #[serde(rename = "asymmetric-decrypt")]
    AsymmetricDecrypt,
    Sign,
    #[serde(rename = "mac-sign")]
    MacSign,
    #[serde(rename = "mac-verify")]
    MacVerify,
    #[serde(rename = "record-read")]
    RecordRead,
    #[serde(rename = "record-write")]
    RecordWrite,
    #[serde(rename = "outbox-deliver")]
    OutboxDeliver,
    #[serde(rename = "key-handle")]
    KeyHandle,
    Manage,
    Admin,
}

impl Scope {
    pub(super) fn from_str(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Scope::Read),
            "record-read" => Some(Scope::RecordRead),
            "record-write" => Some(Scope::RecordWrite),
            "encrypt" => Some(Scope::Encrypt),
            "data-encrypt" => Some(Scope::DataEncrypt),
            "data-decrypt" => Some(Scope::DataDecrypt),
            "asymmetric-decrypt" => Some(Scope::AsymmetricDecrypt),
            "sign" => Some(Scope::Sign),
            "mac-sign" => Some(Scope::MacSign),
            "mac-verify" => Some(Scope::MacVerify),
            "outbox-deliver" => Some(Scope::OutboxDeliver),
            "key-handle" => Some(Scope::KeyHandle),
            "manage" => Some(Scope::Manage),
            "admin" => Some(Scope::Admin),
            _ => None,
        }
    }

    pub(super) fn as_str(&self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::RecordRead => "record-read",
            Scope::RecordWrite => "record-write",
            Scope::Encrypt => "encrypt",
            Scope::DataEncrypt => "data-encrypt",
            Scope::DataDecrypt => "data-decrypt",
            Scope::AsymmetricDecrypt => "asymmetric-decrypt",
            Scope::Sign => "sign",
            Scope::MacSign => "mac-sign",
            Scope::MacVerify => "mac-verify",
            Scope::OutboxDeliver => "outbox-deliver",
            Scope::KeyHandle => "key-handle",
            Scope::Manage => "manage",
            Scope::Admin => "admin",
        }
    }
}

pub(super) fn has_scope(granted: &[Scope], required: &Scope) -> bool {
    if granted.contains(&Scope::Admin) {
        return true;
    }
    // Preserve legacy credentials without giving narrow roles the legacy bundle.
    granted.contains(required)
        || (*required == Scope::OutboxDeliver && granted.contains(&Scope::Manage))
        || (granted.contains(&Scope::Encrypt)
            && matches!(
                required,
                Scope::DataEncrypt | Scope::DataDecrypt | Scope::Sign
            ))
}

pub(super) fn required_scope(path: &str, method: &str) -> Option<Scope> {
    if super::permission_inspection::is_request(path, method) {
        return Some(Scope::Read);
    }
    if path == "/api/v2/kms/external-connection/verify" {
        return Some(Scope::Admin);
    }
    if method == "POST" {
        if let Some((key_id, operation)) = path
            .strip_prefix("/api/v2/kms/keys/")
            .and_then(|suffix| suffix.split_once('/'))
        {
            if !key_id.is_empty() {
                match operation {
                    "asymmetric-decrypt" => return Some(Scope::AsymmetricDecrypt),
                    "symmetric-encrypt" | "raw-encrypt" => return Some(Scope::DataEncrypt),
                    "symmetric-decrypt" | "raw-decrypt" => return Some(Scope::DataDecrypt),
                    "sign-digest" | "sign-message" => return Some(Scope::Sign),
                    "mac-sign" => return Some(Scope::MacSign),
                    "mac-verify" => return Some(Scope::MacVerify),
                    _ => {}
                }
            }
        }
    }
    if path == "/" || path == "/health" {
        return None;
    }
    if path == "/api/auth/whoami" {
        return Some(Scope::Read);
    }
    if path.starts_with("/api/v2/kms/key-creation-operations/") {
        return Some(Scope::Manage);
    }
    if path.starts_with("/api/v2/kms/tenants") {
        if path.split('/').nth(12) == Some("native-import-jobs") {
            return Some(Scope::Manage);
        }
        if path.split('/').nth(12) == Some("key-handles") {
            return Some(Scope::KeyHandle);
        }
        if method == "POST" {
            if let Some((tenant, tail)) = path
                .strip_prefix("/api/v2/kms/tenants/")
                .and_then(|p| p.split_once('/'))
            {
                if !tenant.is_empty()
                    && (tail == "outbox/claim"
                        || tail
                            .strip_prefix("outbox/")
                            .and_then(|p| p.split_once('/'))
                            .is_some_and(|(event, action)| !event.is_empty() && action == "ack"))
                {
                    return Some(Scope::OutboxDeliver);
                }
            }
        }
        if path
            .strip_prefix("/api/v2/kms/tenants/")
            .is_some_and(|relative| relative.split('/').nth(1) == Some("operations"))
        {
            return Some(Scope::Manage);
        }
        return Some(if method == "POST" || method == "PATCH" {
            Scope::Manage
        } else {
            Scope::Read
        });
    }
    if path.starts_with("/api/v1/revocations/") {
        return Some(Scope::Admin);
    }
    if path.starts_with("/api/auth/") {
        return Some(Scope::Admin);
    }
    if (path.starts_with("/api/v1/keys/") || path.starts_with("/api/v2/keys/"))
        && path.ends_with("/encrypt")
    {
        return Some(Scope::RecordWrite);
    }
    if (path.starts_with("/api/v1/records/") || path.starts_with("/api/v2/records/"))
        && (path.ends_with("/decrypt")
            || path.ends_with("/migrate")
            || path.ends_with("/migrate/prepare"))
    {
        return Some(Scope::RecordRead);
    }
    if path.ends_with("/encrypt") {
        return Some(Scope::DataEncrypt);
    }
    if path == "/api/decrypt" {
        return Some(Scope::DataDecrypt);
    }
    // Signing has a distinct permission; legacy Encrypt remains a compatibility bundle.
    // verify and verifying-key require only Read scope (public key operations)
    if path.ends_with("/sign") || path == "/api/assertions/issue" {
        return Some(Scope::Sign);
    }
    if path == "/api/verify" || path.ends_with("/verifying-key") || path == "/api/assertions/verify"
    {
        return Some(Scope::Read);
    }
    if method == "POST" || method == "DELETE" {
        return Some(Scope::Manage);
    }
    Some(Scope::Read)
}
