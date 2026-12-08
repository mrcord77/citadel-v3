//! Linux host-local approval slots for a provisioned file store.
use std::{
    ffi::OsString,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

pub(super) fn anchor(store: &Path) -> Result<Option<PathBuf>, String> {
    let required = match std::env::var_os("CITADEL_REQUIRE_CUSTODY_APPROVAL").as_deref() {
        None => false,
        Some(value) if value == "1" || value == "external" => true,
        _ => return Err("expected CITADEL_REQUIRE_CUSTODY_APPROVAL=1 or external".into()),
    };
    let store = store
        .canonicalize()
        .map_err(|e| format!("resolve store: {e}"))?;
    let mut name = OsString::from(store.file_name().ok_or("expected a named store")?);
    name.push(".custody");
    let path = store.with_file_name(name);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if required {
                Err("required custody enrollment missing".into())
            } else {
                Ok(None)
            }
        }
        Err(e) => Err(format!("inspect custody directory: {e}")),
        Ok(_) => {
            let parent = path.parent().ok_or("invalid custody parent")?;
            if std::fs::metadata(parent).map_err(|e| e.to_string())?.mode() & 0o022 != 0 {
                return Err("custody parent must prevent store replacement".into());
            }
            trusted_path(&path, true)?;
            Ok(Some(path))
        }
    }
}

pub(super) fn trusted_path(path: &Path, directory: bool) -> Result<(), String> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err("expected absolute custody path".into());
    }
    let mut current = PathBuf::from("/");
    for part in path.components().skip(1) {
        let Component::Normal(name) = part else {
            return Err("invalid custody path".into());
        };
        current.push(name);
        let meta = std::fs::symlink_metadata(&current)
            .map_err(|e| format!("inspect custody path: {e}"))?;
        let last = current == path;
        if meta.uid() != 0
            || if last && !directory {
                !meta.is_file() || meta.mode() & 0o022 != 0
            } else {
                !meta.is_dir() || (meta.mode() & 0o022 != 0 && (last || meta.mode() & 0o1000 == 0))
            }
        {
            return Err("custody path must be root-controlled".into());
        }
    }
    Ok(())
}

#[cfg(all(feature = "hqc-records", not(feature = "fips")))]
pub(super) use approvals::approve;

#[cfg(all(feature = "hqc-records", not(feature = "fips")))]
mod approvals {
    use std::{
        fs::{File, OpenOptions},
        io::{Read, Seek, SeekFrom, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
    };
    fn uid() -> u32 {
        // SAFETY: geteuid has no arguments or preconditions.
        unsafe { libc::geteuid() }
    }

    fn slot(path: &Path, write: bool) -> Result<(File, u32), String> {
        let file = OpenOptions::new()
            .read(true)
            .write(write)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("open approval: {e}"))?;
        let m = file.metadata().map_err(|e| e.to_string())?;
        if !m.is_file() || m.nlink() != 1 || m.uid() == 0 || m.mode() & 0o022 != 0 {
            return Err("invalid custody approval slot".into());
        }
        Ok((file, m.uid()))
    }

    pub(crate) fn check(anchor: &Path, digest: &str) -> Result<(), String> {
        let (mut first, a) = slot(&anchor.join("first"), false)?;
        let (mut second, b) = slot(&anchor.join("second"), false)?;
        if a == b || [0, a, b].contains(&uid()) {
            return Err("service and approvers require separate non-root identities".into());
        }
        File::lock_shared(&first).map_err(|e| e.to_string())?;
        File::lock_shared(&second).map_err(|e| e.to_string())?;
        let expected = format!("{digest}\n");
        for file in [&mut first, &mut second] {
            let mut receipt = Vec::new();
            file.take(66)
                .read_to_end(&mut receipt)
                .map_err(|e| e.to_string())?;
            if receipt != expected.as_bytes() {
                return Err("two current matching custody approvals required".into());
            }
        }
        Ok(())
    }

    pub(crate) fn approve(anchor: &Path, digest: &str) -> Result<(), String> {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("expected lowercase SHA-256 digest".into());
        }
        let first = anchor.join("first");
        let second = anchor.join("second");
        let (_, a) = slot(&first, false)?;
        let (_, b) = slot(&second, false)?;
        if a == b {
            return Err("duplicate custodian identity".into());
        }
        let path = if uid() == a {
            first
        } else if uid() == b {
            second
        } else {
            return Err("caller is not an enrolled custodian".into());
        };
        let (mut file, owner) = slot(&path, true)?;
        if owner != uid() {
            return Err("custody owner changed".into());
        }
        file.lock().map_err(|e| e.to_string())?;
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        writeln!(file, "{digest}")
            .and_then(|_| file.set_len(65))
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())
    }
}

#[cfg(all(feature = "hqc-records", not(feature = "fips")))]
pub(super) fn check(anchor: &Path, digest: &str) -> Result<(), String> {
    use citadel_signer::{custody::Challenge, MLDSA65_VK_BYTES};
    use std::io::Write;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Authorities {
        deployment: String,
        public_keys: [String; 2],
    }

    approvals::check(anchor, digest)?;
    let path = anchor.join("external.json");
    match std::fs::symlink_metadata(&path) {
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && std::env::var("CITADEL_REQUIRE_CUSTODY_APPROVAL").as_deref()
                    != Ok("external") =>
        {
            return Ok(())
        }
        Err(e) => return Err(format!("external custody authorities unavailable: {e}")),
        Ok(_) => trusted_path(&path, false)?,
    }
    let authorities: Authorities =
        serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let a =
        hex::decode(&authorities.public_keys[0]).map_err(|_| "invalid first custody public key")?;
    let b = hex::decode(&authorities.public_keys[1])
        .map_err(|_| "invalid second custody public key")?;
    if a.len() != MLDSA65_VK_BYTES || b.len() != MLDSA65_VK_BYTES || a == b {
        return Err("expected distinct ML-DSA-65 custody keys".into());
    }
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let challenge = Challenge {
        deployment: authorities.deployment,
        proposal: digest.into(),
        nonce: hex::encode(nonce),
    };
    let message = challenge.signing_input()?;
    {
        let mut out = std::io::stdout().lock();
        writeln!(
            out,
            "CITADEL_CUSTODY_CHALLENGE {}",
            serde_json::to_string(&challenge).map_err(|e| e.to_string())?
        )
        .and_then(|_| out.flush())
        .map_err(|e| e.to_string())?;
    }
    // A stalled relay must not keep a pending migration or startup alive indefinitely.
    let (result, pending) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let verified = verify_responses(std::io::stdin().lock(), &[a, b], &message);
        let _ = result.send(verified);
    });
    pending
        .recv_timeout(std::time::Duration::from_secs(300))
        .map_err(|_| "external custody response deadline or reader failure")??;
    approvals::check(anchor, digest)
}

#[cfg(all(feature = "hqc-records", not(feature = "fips")))]
fn verify_responses(
    mut input: impl std::io::BufRead,
    keys: &[Vec<u8>; 2],
    message: &[u8],
) -> Result<(), String> {
    use std::io::{BufRead, Read};
    for key in keys {
        let mut line = Vec::new();
        let len = 2 * citadel_signer::MLDSA65_SIG_BYTES;
        (&mut input)
            .take((len + 2) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|e| e.to_string())?;
        if line.len() != len + 1 || line.pop() != Some(b'\n') {
            return Err("missing or malformed external custody signature".into());
        }
        let sig = hex::decode(line).map_err(|_| "invalid external custody signature")?;
        if !citadel_signer::verify_message(key, message, &sig).unwrap_or(false) {
            return Err("invalid external custody signature".into());
        }
    }
    Ok(())
}
