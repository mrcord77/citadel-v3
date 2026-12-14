//! Shared filesystem fencing for independently retained PostgreSQL checkpoints.
//! Callers retain their own record schema, identity and snapshot digest checks.
use std::path::Path;

/// Open an existing runtime lease, or create one during explicit enrollment.
pub fn open_lease(path: &Path, initialize: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options
        .create(initialize)
        .truncate(false)
        .read(true)
        .write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let lease = options.open(path)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match lease.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(error) => return Err(error.into()),
        }
    }
    validate_lease(&lease, path)?;
    Ok(lease)
}

/// Verify that the held lease still names the same regular file.
pub fn validate_lease(lease: &std::fs::File, path: &Path) -> std::io::Result<()> {
    let opened = lease.metadata()?;
    let named = std::fs::symlink_metadata(path)?;
    if !opened.is_file() || !named.is_file() || opened.len() != 0 || named.len() != 0 {
        return Err(std::io::Error::other(
            "checkpoint lease is not a regular empty file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != named.dev()
            || opened.ino() != named.ino()
            || opened.nlink() != 1
            || named.nlink() != 1
        {
            return Err(std::io::Error::other("checkpoint lease was replaced"));
        }
    }
    Ok(())
}

/// Read a bounded checkpoint through a no-follow file handle on Unix.
pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> std::io::Result<T> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 2048 {
        return Err(std::io::Error::other("invalid checkpoint file"));
    }
    let mut bytes = Vec::new();
    file.take(2049).read_to_end(&mut bytes)?;
    if bytes.len() > 2048 {
        return Err(std::io::Error::other("checkpoint file exceeds its bound"));
    }
    serde_json::from_slice(&bytes).map_err(std::io::Error::other)
}

/// Synchronize enrollment or atomically replace an existing Linux floor.
pub fn persist_checkpoint(path: &Path, bytes: &[u8], initializing: bool) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| std::io::Error::other("checkpoint parent required"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    if initializing {
        temporary
            .persist_noclobber(path)
            .map_err(|error| error.error)?;
    } else {
        replace_existing(temporary.path(), path)?;
        temporary.close()?;
    }
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

// Both names must exist at the exchange. A late transaction cannot recreate
// a floor removed while its database publication was in flight.
#[cfg(target_os = "linux")]
fn replace_existing(temporary: &Path, target: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from = CString::new(temporary.as_os_str().as_bytes())?;
    let to = CString::new(target.as_os_str().as_bytes())?;
    // SAFETY: both NUL-terminated buffers remain valid for the entire syscall.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn replace_existing(_temporary: &Path, _target: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other(
        "checkpoint publication requires Linux",
    ))
}
