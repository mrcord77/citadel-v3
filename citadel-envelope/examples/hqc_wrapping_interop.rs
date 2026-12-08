//! Test adapter for the disposable cross-language migration fixture.
use citadel_envelope::hqc_record::Transcript;
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

fn field<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut value = [0; N];
    input.read_exact(&mut value)?;
    Ok(value)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = io::stdin().lock();
    let xwing = Zeroizing::new(field(&mut input)?);
    let hqc = Zeroizing::new(field(&mut input)?);
    let transcript = Transcript {
        xwing_ciphertext: &field(&mut input)?,
        hqc_ciphertext: &field(&mut input)?,
        xwing_public_key: &field(&mut input)?,
        hqc_public_key: &field(&mut input)?,
    };
    let dek = Zeroizing::new(field(&mut input)?);
    let mut aad = Vec::new();
    input.take(65537).read_to_end(&mut aad)?;
    if aad.len() > 65536 {
        return Err("oversize fixture context".into());
    }
    let wrapped = transcript
        .wrap(&xwing, &hqc, &dek, &aad)
        .map_err(|_| "wrap failed")?;
    if *transcript
        .unwrap(&xwing, &hqc, &wrapped, &aad)
        .map_err(|_| "unwrap failed")?
        != *dek
    {
        return Err("native key mismatch".into());
    }
    io::stdout().lock().write_all(&wrapped)?;
    Ok(())
}
