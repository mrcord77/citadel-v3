//! Offline request receipts binding a business operation to two provider leases.
use crate::dsa;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub witness: String,
    pub version: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub format: String,
    pub deployment: String,
    pub tenant: String,
    pub object_id: String,
    pub revision: u64,
    pub source_sha256: String,
    #[serde(default = "api_reported", skip_serializing_if = "is_api_reported")]
    pub target_evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_sha256: Option<String>,
    pub operation: String,
    pub destination: String,
    pub start: i64,
    pub end: i64,
    pub targets: [Target; 2],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub request: Request,
    pub signature: String,
    pub lease_signatures: [String; 2],
}

fn is_api_reported(value: &str) -> bool {
    value == "api-reported"
}

fn api_reported() -> String {
    "api-reported".into()
}

fn hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Request {
    pub fn validate(&self) -> Result<(), String> {
        if self.format != "citadel-release-request-v1"
            || !hash(&self.deployment)
            || !hash(&self.source_sha256)
            || self.start <= 0
            || self.end <= self.start
            || self.end - self.start > 900
        {
            return Err("invalid request format, identity or window".into());
        }
        match (self.target_evidence.as_str(), &self.candidate_sha256) {
            ("api-reported", None) => {}
            ("authenticated-candidate-components-v1", Some(digest)) if hash(digest) => {}
            _ => return Err("invalid target evidence".into()),
        }
        for field in [
            &self.tenant,
            &self.object_id,
            &self.operation,
            &self.destination,
        ] {
            if field.is_empty() || field.len() > 256 || field.chars().any(char::is_control) {
                return Err("invalid request context".into());
            }
        }
        for (target, prefix) in self.targets.iter().zip(["xwing-", "hqc-1-v5.1-"]) {
            if !hash(&target.witness)
                || !hash(&target.sha256)
                || !target.version.strip_prefix(prefix).is_some_and(hash)
            {
                return Err("invalid ordered release target".into());
            }
        }
        Ok(())
    }

    fn message(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let mut message = b"citadel-business-release-v1\0".to_vec();
        message.extend(serde_json::to_vec(self).map_err(|e| e.to_string())?);
        Ok(message)
    }

    pub fn lease_message(&self, i: usize) -> Vec<u8> {
        let t = &self.targets[i];
        format!(
            "citadel-kem-release-v1\0{}\n{}\n{}\n{}\n{}\n",
            t.witness, t.version, t.sha256, self.start, self.end
        )
        .into_bytes()
    }
}

/// The approved request must come from the independently trusted application
/// catalog. A proposal supplied only by the API cannot establish this trust.
pub fn sign(approved: &Request, proposed: Request, seed: &[u8]) -> Result<Receipt, String> {
    approved.validate()?;
    if *approved != proposed {
        return Err("proposal differs from independently approved request".into());
    }
    let signature =
        hex::encode(dsa::sign_message(seed, &proposed.message()?).map_err(|e| e.to_string())?);
    let mut lease_signatures = [String::new(), String::new()];
    for (i, signature) in lease_signatures.iter_mut().enumerate() {
        *signature = hex::encode(
            dsa::sign_message(seed, &proposed.lease_message(i)).map_err(|e| e.to_string())?,
        );
    }
    Ok(Receipt {
        request: proposed,
        signature,
        lease_signatures,
    })
}

/// Verify both context approvals and all four provider lease signatures before
/// extracting any lease for publication.
pub fn verify(
    approved: &Request,
    receipts: &[Receipt; 2],
    keys: &[Vec<u8>; 2],
    now: i64,
) -> Result<(), String> {
    let message = approved.message()?;
    if now < approved.start || now >= approved.end || keys[0] == keys[1] {
        return Err("expired request or duplicate custodians".into());
    }
    for (receipt, key) in receipts.iter().zip(keys) {
        if receipt.request != *approved {
            return Err("receipt differs from independently approved request".into());
        }
        let signature = hex::decode(&receipt.signature).map_err(|e| e.to_string())?;
        if !dsa::verify_message(key, &message, &signature).map_err(|e| e.to_string())? {
            return Err("invalid request signature".into());
        }
        for (i, signature) in receipt.lease_signatures.iter().enumerate() {
            let signature = hex::decode(signature).map_err(|e| e.to_string())?;
            if !dsa::verify_message(key, &approved.lease_message(i), &signature)
                .map_err(|e| e.to_string())?
            {
                return Err("invalid provider lease signature".into());
            }
        }
    }
    Ok(())
}
