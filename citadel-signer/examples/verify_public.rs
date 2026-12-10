//! Verify an exported ML-DSA-65 public key and signature without a keystore.
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    public_key_hex: String,
    payload_hex: String,
    signature_hex: String,
    expected_valid: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("provide fixture JSON path")?;
    let fixture: Fixture = serde_json::from_slice(&std::fs::read(path)?)?;
    let valid = citadel_signer::dsa::verify_message(
        &hex::decode(fixture.public_key_hex)?,
        &hex::decode(fixture.payload_hex)?,
        &hex::decode(fixture.signature_hex)?,
    )?;
    if valid != fixture.expected_valid {
        return Err("unexpected signature verification result".into());
    }
    println!("verified expected result: {valid}");
    Ok(())
}
