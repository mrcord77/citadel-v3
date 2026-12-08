//! A one-use approval for one API process and previously reviewed custody proposal.
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub deployment: String,
    pub proposal: String,
    pub nonce: String,
}

impl Challenge {
    pub fn signing_input(&self) -> Result<Vec<u8>, String> {
        let mut input = b"citadel-custody-activation-ml-dsa-65-v1\0".to_vec();
        for field in [&self.deployment, &self.proposal, &self.nonce] {
            if field.len() != 64
                || !field
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err("expected a lowercase 32-byte hex field".into());
            }
            input.extend(hex::decode(field).map_err(|e| e.to_string())?);
        }
        Ok(input)
    }
}
