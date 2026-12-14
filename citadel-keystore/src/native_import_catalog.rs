//! Durable native AES import job format shared by the API and encrypted archive reader.
use super::{valid_id, ImportRecipient, ImportScope};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub name: String,
    pub expires_unix: i64,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Reserved,
    Prepared,
    Staged,
    Publishing,
    Completed,
    Cancelled,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub scope: ImportScope,
    pub ring: String,
    pub intent: Intent,
    pub phase: Phase,
    pub recipient: Option<ImportRecipient>,
    pub packet_sha256: Option<String>,
}

impl Job {
    pub fn consistent(&self) -> bool {
        if ![
            &self.scope.job_id,
            &self.scope.key_id,
            &self.scope.parent_id,
            &self.scope.domain_id,
        ]
        .into_iter()
        .all(|id| valid_id(id))
            || self.scope.job_id == self.scope.key_id
            || self.scope.issuer_id.is_empty()
            || self.scope.issuer_id.len() > 128
            || self.intent.name.is_empty()
            || self.intent.name.len() > 256
        {
            return false;
        }
        let Some(r) = &self.recipient else {
            return matches!(self.phase, Phase::Reserved | Phase::Cancelled)
                && self.packet_sha256.is_none();
        };
        if r.scope != self.scope
            || r.expires_unix != self.intent.expires_unix
            || r.cancelled != (self.phase == Phase::Cancelled)
        {
            return false;
        }
        if !r.cancelled
            && !r
                .archive_wrapping_reference()
                .is_some_and(|(parent, version)| parent == self.scope.parent_id && version > 0)
        {
            return false;
        }
        match self.phase {
            Phase::Reserved => false,
            Phase::Prepared => {
                r.credential.is_some() && r.staged.is_none() && self.packet_sha256.is_none()
            }
            Phase::Staged | Phase::Publishing | Phase::Completed => {
                // The controller hashes the submitted packet as received. The recipient hashes decoded ciphertext.
                let is_digest = |value: &str| {
                    value.len() == 64
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                };
                self.packet_sha256.as_deref().is_some_and(is_digest)
                    && r.staged
                        .as_ref()
                        .is_some_and(|stage| is_digest(&stage.packet_sha256))
            }
            Phase::Cancelled => r.credential.is_none() && r.staged.is_none(),
        }
    }
}
