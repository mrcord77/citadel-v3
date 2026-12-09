//! Offline custody signer. Input consists exclusively of public challenge data.
#[cfg(unix)]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use citadel_signer::{custody::Challenge, dsa};
    use std::{
        fs::{File, OpenOptions},
        io::{Read, Write},
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };
    use zeroize::Zeroizing;
    fn sign(path: &str, message: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        let mut f = File::open(path)?;
        let meta = f.metadata()?;
        if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() != 32 {
            return Err("expected a private 32-byte seed file".into());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        f.read_exact(seed.as_mut())?;
        println!(
            "{}",
            hex::encode(dsa::sign_message(seed.as_slice(), message)?)
        );
        Ok(())
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen", path] => {
            let (public,seed) = dsa::generate_keypair()?;
            let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
            f.write_all(seed.as_slice())?;
            f.sync_all()?;
            println!("{}", hex::encode(public));
        }
        ["sign", path, deployment, approved_digest] => {
            let mut raw=Vec::new();
            std::io::stdin().take(1025).read_to_end(&mut raw)?;
            if raw.len()>1024 {return Err("oversize challenge".into());}
            let c:Challenge=serde_json::from_slice(&raw)?;
            if c.deployment!=*deployment || c.proposal!=*approved_digest {
                return Err("challenge differs from independently approved deployment or proposal".into());
            }
            let message=c.signing_input()?;
            sign(path,&message)?;
        }
        ["sign-release", path, witness, version, ciphertext, start, end] => {
            let canonical_hash=|s:&str|s.len()==64 && s.bytes().all(|b|b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            let key=["xwing-", "ml-kem-768-", "ml-kem-1024-", "hqc-1-v5.1-"]
                .iter().find_map(|prefix| version.strip_prefix(prefix));
            if !canonical_hash(witness) || !canonical_hash(ciphertext) || !key.is_some_and(canonical_hash) {
                return Err("invalid release target".into());
            }
            let start=start.parse::<i64>()?;
            let end=end.parse::<i64>()?;
            if start<=0 || end<=start || end-start>900 { return Err("expected a release window of 1 to 900 seconds".into()); }
            let message=format!("citadel-kem-release-v1\0{witness}\n{version}\n{ciphertext}\n{start}\n{end}\n");
            sign(path,message.as_bytes())?;
        }
        _ => return Err("usage: citadel-custodian keygen NEW_SEED | sign SEED TRUSTED_DEPLOYMENT APPROVED_DIGEST < challenge.json | sign-release SEED WITNESS VERSION CIPHERTEXT_SHA256 START END".into())
    }
    Ok(())
}
#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    run()
}
#[cfg(not(unix))]
fn main() {
    eprintln!("offline custody signing requires Unix file permissions");
    std::process::exit(1);
}
