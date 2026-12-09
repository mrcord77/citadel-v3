// SPDX-License-Identifier: AGPL-3.0-or-later
//! Persist the cryptographic identity derived from both token objects.
use citadel_keystore::DeviceRootProvider;
use std::{fs, io, path::Path};

const MARKER: &str = ".device-root-v1";

/// Keep a shared directory lease for the service lifetime. A fresh enrollment
/// must exclude other API profiles and file-key CLI users until its marker is durable.
#[cfg(target_os = "linux")]
pub(super) fn enter(data: &Path, device: Option<&DeviceRootProvider>) -> io::Result<fs::File> {
    let directory = fs::File::open(data)?;
    let creating = device.is_some() && !data.join(MARKER).try_exists()?;
    if creating {
        directory.try_lock().map_err(io::Error::from)?;
    } else {
        directory.try_lock_shared().map_err(io::Error::from)?;
    }
    check(data, device)?;
    if creating {
        directory.try_lock_shared().map_err(io::Error::from)?;
        check(data, device)?;
    }
    Ok(directory)
}

pub(super) fn check(data: &Path, device: Option<&DeviceRootProvider>) -> io::Result<()> {
    let marker = data.join(MARKER);
    let exists = match fs::symlink_metadata(&marker) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let Some(device) = device else {
        return if exists {
            Err(io::Error::other("store requires device-root custody"))
        } else {
            Ok(())
        };
    };
    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Write};
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        if data.canonicalize()? != data {
            return Err(io::Error::other(
                "device-root requires a canonical absolute data directory",
            ));
        }
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        for parent in data.ancestors() {
            let meta = fs::metadata(parent)?;
            let sticky_ancestor = parent != data && meta.uid() == 0 && meta.mode() & 0o1000 != 0;
            if !(meta.uid() == uid || meta.uid() == 0)
                || (meta.mode() & 0o022 != 0 && !sticky_ancestor)
            {
                return Err(io::Error::other("untrusted device-root data path"));
            }
        }
        let expected = format!("citadel-device-root-v1\n{}\n", device.identity());
        if exists {
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&marker)?;
            let meta = file.metadata()?;
            if !meta.is_file()
                || meta.uid() != uid
                || meta.nlink() != 1
                || meta.mode() & 0o077 != 0
                || meta.len() != expected.len() as u64
            {
                return Err(io::Error::other("invalid device-root enrollment marker"));
            }
            let mut value = Vec::new();
            file.take(1024).read_to_end(&mut value)?;
            if value != expected.as_bytes() {
                return Err(io::Error::other(
                    "device-root token keys do not match enrollment",
                ));
            }
        } else {
            let keys = data.join("keys");
            if keys.try_exists()? {
                for entry in fs::read_dir(keys)? {
                    if entry?.file_name() != ".revocation-authority" {
                        return Err(io::Error::other(
                            "device-root enrollment requires an empty keystore",
                        ));
                    }
                }
            }
            if data.join("api-keys.json").try_exists()? {
                return Err(io::Error::other(
                    "existing credential store requires original custody enrollment",
                ));
            }
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(marker)?;
            file.write_all(expected.as_bytes())?;
            file.sync_all()?;
            fs::File::open(data)?.sync_all()?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = device;
        Err(io::Error::other("device-root requires Linux"))
    }
}
