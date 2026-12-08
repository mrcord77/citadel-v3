//! Offline request-bound provider approval and verification.
#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use citadel_signer::release_request::{self, Receipt, Request};
    use std::{
        fs,
        io::Read,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };
    use zeroize::Zeroizing;
    fn read<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, Box<dyn std::error::Error>> {
        let raw = fs::read(path)?;
        if raw.len() > 65536 {
            return Err("oversize public request data".into());
        }
        Ok(serde_json::from_slice(&raw)?)
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["sign", seed, approved] => {
            let approved: Request = read(approved)?;
            let mut proposal = Vec::new();
            std::io::stdin().take(65537).read_to_end(&mut proposal)?;
            if proposal.len() > 65536 { return Err("oversize proposal".into()); }
            let proposal: Request = serde_json::from_slice(&proposal)?;
            let mut file = fs::File::open(seed)?;
            let meta = file.metadata()?;
            if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() != 32 {
                return Err("expected private 32-byte signer seed".into());
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            file.read_exact(seed.as_mut())?;
            let receipt = release_request::sign(&approved, proposal, seed.as_slice())?;
            println!("{}", serde_json::to_string(&receipt)?);
        }
        ["verify", approved, pins, first, second] => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Pins { public_keys: [String; 2] }
            let request: Request = read(approved)?;
            let pins: Pins = read(pins)?;
            let keys = [hex::decode(&pins.public_keys[0])?, hex::decode(&pins.public_keys[1])?];
            let receipts: [Receipt; 2] = [read(first)?, read(second)?];
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs().try_into()?;
            release_request::verify(&request, &receipts, &keys, now)?;
            let leases: Vec<_> = request.targets.iter().enumerate().map(|(i,t)| serde_json::json!({
                "witness":t.witness,"version":t.version,"sha256":t.sha256,
                "lease":{"start":request.start,"end":request.end,
                    "signatures":[receipts[0].lease_signatures[i],receipts[1].lease_signatures[i]]}
            })).collect();
            println!("{}", serde_json::to_string(&leases)?);
        }
        _ => return Err("usage: citadel-release-request sign SEED TRUSTED_REQUEST < PROPOSAL | verify TRUSTED_REQUEST PINS FIRST_RECEIPT SECOND_RECEIPT".into()),
    }
    Ok(())
}
#[cfg(not(unix))]
fn main() {
    eprintln!("offline signing requires Unix file permissions");
    std::process::exit(1);
}
