//! Independently retained, monotonic AES invocation reservations.
use super::*;

const HARD_LIMIT: u64 = 1u64 << 32;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedAesUsage {
    used: u64,
    limit: u64,
}

impl ManagedAesUsage {
    pub(super) fn valid(&self) -> bool {
        self.used <= HARD_LIMIT && (1..=HARD_LIMIT).contains(&self.limit)
    }

    /// A lower retained limit cannot be raised by restoring old policy or metadata.
    pub(crate) fn reserve(&mut self, observed: u64, limit: u64) -> io::Result<Option<u64>> {
        if observed > HARD_LIMIT || !(1..=HARD_LIMIT).contains(&limit) {
            return Err(invalid("invalid managed AES usage or limit"));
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
}
