// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared with the offline coordinator. Keep the returned lock open through use.
use std::{fs, io, os::fd::AsRawFd, path::Path};

pub fn check(data: &Path) -> io::Result<()> {
    match fs::symlink_metadata(data.join(".external-master-rekey")) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(io::Error::other(
            "offline ExternalMaster rotation in progress; finish verification before startup",
        )),
    }
}

/// Directory locking also works for read-only CLI operations on legacy stores
/// which have no API migration-lock file. The coordinator locks both objects.
pub fn enter_existing(data: &Path) -> io::Result<Option<fs::File>> {
    let directory = match fs::File::open(data) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // SAFETY: the descriptor is open for the lifetime of the lock.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    check(data)?;
    Ok(Some(directory))
}
