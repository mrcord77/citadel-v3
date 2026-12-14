//! Independently retained, monotonic AES invocation and native signing counts.
use super::*;

const HARD_LIMIT: u64 = 1u64 << 32;

pub(crate) type ManagedAesUsage = RetainedUsage<HARD_LIMIT>;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedUsage<const MAXIMUM: u64> {
    used: u64,
    limit: u64,
}

impl<const MAXIMUM: u64> RetainedUsage<MAXIMUM> {
    pub(super) fn valid(&self) -> bool {
        self.used <= MAXIMUM && (1..=MAXIMUM).contains(&self.limit)
    }

    /// A lower retained limit cannot be raised by restoring old policy or metadata.
    pub(crate) fn reserve(&mut self, observed: u64, limit: u64) -> io::Result<Option<u64>> {
        if observed > MAXIMUM || !(1..=MAXIMUM).contains(&limit) {
            return Err(invalid("invalid retained usage or limit"));
        }
        self.limit = if self.limit == 0 {
            limit
        } else {
            self.limit.min(limit)
        };
        self.used = self.used.max(observed);
        if self.used >= self.limit {
            return Ok(None);
        }
        self.used += 1;
        Ok(Some(self.used))
    }
}

impl Revocations {
    /// Authenticate a snapshot without creating a lock, allocating a counter,
    /// reconciling history or writing a checkpoint. Contention is a retryable read error.
    pub(crate) fn read_signing_usage(&self, id: &str) -> io::Result<Option<(u64, u64)>> {
        if !canonical_hex(id, 32) {
            return Err(invalid("invalid signing key ID"));
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        }
        let guard = options.open(self.checkpoint_dir.join("authority.lock"))?;
        if !guard.metadata()?.is_file() {
            return Err(invalid("authority lock must be a regular file"));
        }
        guard.try_lock_shared().map_err(|e| match e {
            fs::TryLockError::WouldBlock => {
                io::Error::new(io::ErrorKind::WouldBlock, "signing usage authority busy")
            }
            fs::TryLockError::Error(error) => error,
        })?;
        let checkpoint = self.checkpoint()?;
        self.checked(&checkpoint)?;
        Ok(checkpoint
            .signing_usage
            .get(id)
            .map(|usage| (usage.used, usage.limit)))
    }

    pub(crate) fn reserve_signing_usage(
        &self,
        id: &str,
        observed: u64,
        limit: Option<u64>,
    ) -> io::Result<Option<u64>> {
        if !canonical_hex(id, 32) {
            return Err(invalid("invalid signing key ID"));
        }
        let _guard = self.lock(true)?;
        let mut cp = self.checkpoint()?;
        let history = self.checked(&cp)?;
        if history.terminal.contains_key(id) || history.requests.contains(id) {
            return Err(invalid("signing key denied by retained history"));
        }
        if cp.deployment.is_empty() {
            cp.deployment = history.deployment.clone();
        }
        // An unbounded key with no retained limit keeps its existing metadata accounting.
        if limit.is_none() && !cp.signing_usage.contains_key(id) {
            return Ok(observed.checked_add(1));
        }
        if limit == Some(0) {
            return Ok(None);
        }
        let result = cp
            .signing_usage
            .entry(id.to_owned())
            .or_default()
            .reserve(observed, limit.unwrap_or(u64::MAX))?;
        self.write_checkpoint(&cp, false)?;
        Ok(result)
    }
    pub(crate) fn reserve_managed_aes_usage(
        &self,
        id: &str,
        observed: u64,
        limit: u64,
    ) -> io::Result<Option<u64>> {
        if !canonical_hex(id, 32) {
            return Err(invalid("invalid AES key ID"));
        }
        let _guard = self.lock(true)?;
        let mut checkpoint = self.checkpoint()?;
        let history = self.checked(&checkpoint)?;
        if checkpoint.deployment.is_empty() {
            checkpoint.deployment = history.deployment.clone();
        }
        if history.terminal.contains_key(id) || history.requests.contains(id) {
            return Err(invalid("AES key denied by retained history"));
        }
        let result = checkpoint
            .managed_aes_usage
            .entry(id.to_owned())
            .or_default()
            .reserve(observed, limit)?;
        // Acknowledgement precedes AES-GCM itself. An ambiguous write can burn a
        // reservation, and its retry allocates another slot instead of reusing it.
        self.write_checkpoint(&checkpoint, false)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocations::credential_tests::authority;

    #[test]
    fn stale_metadata_and_raised_limits_cannot_reset_reservations() {
        let (_root, retained, deployment) = authority();
        let id = "0123456789abcdef0123456789abcdef";
        assert!(!serde_json::to_value(retained.checkpoint().unwrap())
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("managed_aes_usage"));
        for expected in 1..=3 {
            assert_eq!(
                retained.reserve_managed_aes_usage(id, 0, 3).unwrap(),
                Some(expected)
            );
        }
        assert_eq!(
            retained.reserve_managed_aes_usage(id, 0, 100).unwrap(),
            None
        );
        assert_eq!(retained.reserve_managed_aes_usage(id, 1, 3).unwrap(), None);
        assert_eq!(retained.snapshot().unwrap().deployment(), deployment);
        retained.request(&deployment, id).unwrap();
        retained.reconcile().unwrap();
        assert!(retained.reserve_managed_aes_usage(id, 0, 3).is_err());
        assert_eq!(retained.checkpoint().unwrap().managed_aes_usage[id].used, 3);
    }

    #[test]
    fn missing_retained_files_deny_without_issuing_an_invocation() {
        let (root, retained, _) = authority();
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            retained.reserve_managed_aes_usage(id, 0, 5).unwrap(),
            Some(1)
        );
        let journal = retained.journal_dir.join("revocations.json");
        let journal_bytes = fs::read(&journal).unwrap();
        fs::remove_file(&journal).unwrap();
        assert!(retained.reserve_managed_aes_usage(id, 0, 5).is_err());
        fs::write(&journal, journal_bytes).unwrap();
        assert_eq!(
            retained.reserve_managed_aes_usage(id, 0, 5).unwrap(),
            Some(2)
        );
        let offline = root.path().join("checkpoint-offline");
        fs::rename(&retained.checkpoint_dir, &offline).unwrap();
        assert!(retained.reserve_managed_aes_usage(id, 0, 5).is_err());
        fs::rename(offline, &retained.checkpoint_dir).unwrap();
        assert_eq!(
            retained.reserve_managed_aes_usage(id, 0, 5).unwrap(),
            Some(3)
        );
    }

    #[test]
    fn distinct_mldsa_clients_share_one_retained_limit() {
        let (_root, authority, _) = authority();
        let id = "0123456789abcdef0123456789abcdef";
        let mut results: Vec<_> = (0..12)
            .map(|_| {
                let client = authority.clone();
                std::thread::spawn(move || client.reserve_signing_usage(id, 0, Some(5)).unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|t| t.join().unwrap())
            .collect();
        results.sort_unstable();
        assert_eq!(results, vec![1, 2, 3, 4, 5]);
        assert_eq!(authority.reserve_signing_usage(id, 0, None).unwrap(), None);
        assert_eq!(
            authority.reserve_managed_aes_usage(id, 0, 1).unwrap(),
            Some(1)
        );
    }

    #[test]
    fn concurrent_reservations_share_the_retained_limit() {
        let (_root, retained, _) = authority();
        let id = "0123456789abcdef0123456789abcdef";
        let tasks: Vec<_> = (0..24)
            .map(|_| {
                let retained = retained.clone();
                std::thread::spawn(move || retained.reserve_managed_aes_usage(id, 0, 17).unwrap())
            })
            .collect();
        let mut reserved: Vec<_> = tasks
            .into_iter()
            .filter_map(|task| task.join().unwrap())
            .collect();
        reserved.sort();
        assert_eq!(reserved, (1..=17).collect::<Vec<_>>());
        assert_eq!(retained.reserve_managed_aes_usage(id, 0, 17).unwrap(), None);
    }
    #[test]
    fn signing_budget_reads_are_exact_nonmutating_and_never_recreate_authority() {
        let (root, authority, _) = authority();
        let id = "ab".repeat(16);
        assert_eq!(authority.read_signing_usage(&id).unwrap(), None);
        assert_eq!(
            authority.reserve_signing_usage(&id, 0, Some(2)).unwrap(),
            Some(1)
        );
        assert_eq!(
            authority.reserve_signing_usage(&id, 1, Some(2)).unwrap(),
            Some(2)
        );
        let checkpoint = authority.checkpoint_dir.join("checkpoint.sha256");
        let journal = authority.journal_dir.join("revocations.json");
        let before = (fs::read(&checkpoint).unwrap(), fs::read(&journal).unwrap());
        for _ in 0..8 {
            assert_eq!(authority.read_signing_usage(&id).unwrap(), Some((2, 2)));
        }
        assert_eq!(
            (fs::read(&checkpoint).unwrap(), fs::read(&journal).unwrap()),
            before
        );
        let lock = authority.checkpoint_dir.join("authority.lock");
        fs::remove_file(&lock).unwrap();
        assert!(authority.read_signing_usage(&id).is_err());
        assert!(authority.snapshot().is_err());
        assert!(!lock.exists());
        assert!(root.path().exists());
    }
}
