// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Process-local active-request accounting keyed by authenticated credential ID.
//! No queue, rate-budget refund, persistence, or tenant identity inference.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

pub(super) const MAX_ACTIVE_PER_CREDENTIAL: usize = 16;

pub(super) struct CredentialAdmission {
    active: Arc<Mutex<HashMap<String, usize>>>,
    per_credential: usize,
    max_identities: usize,
}

impl CredentialAdmission {
    pub(super) fn new(per_credential: usize, max_identities: usize) -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            per_credential,
            max_identities,
        }
    }

    /// The short synchronous lock makes acquisition and Drop cancellation-safe.
    /// Poisoned accounting fails closed. No lock is held over an await.
    pub(super) fn try_acquire(&self, id: &str) -> Option<CredentialPermit> {
        let mut active = self.active.lock().ok()?;
        if self.per_credential == 0
            || (!active.contains_key(id) && active.len() >= self.max_identities)
        {
            return None;
        }
        let count = active.entry(id.to_owned()).or_default();
        if *count >= self.per_credential {
            return None;
        }
        *count += 1;
        Some(CredentialPermit {
            active: self.active.clone(),
            id: id.to_owned(),
        })
    }
}

pub(super) struct CredentialPermit {
    active: Arc<Mutex<HashMap<String, usize>>>,
    id: String,
}

impl Drop for CredentialPermit {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.lock() {
            if let Some(count) = active.get_mut(&self.id) {
                *count -= 1;
                if *count == 0 {
                    active.remove(&self.id);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_identity_tracking_and_reclaims_only_after_last_permit() {
        let limiter = CredentialAdmission::new(2, 1);
        let first = limiter.try_acquire("a").unwrap();
        let second = limiter.try_acquire("a").unwrap();
        assert!(limiter.try_acquire("a").is_none());
        assert!(limiter.try_acquire("b").is_none());
        drop(first);
        assert!(limiter.try_acquire("b").is_none());
        drop(second);
        assert!(limiter.active.lock().unwrap().is_empty());
        assert!(limiter.try_acquire("b").is_some());
        assert!(CredentialAdmission::new(0, 1).try_acquire("a").is_none());
        assert!(CredentialAdmission::new(1, 0).try_acquire("a").is_none());
    }

    #[test]
    fn concurrent_contenders_share_one_exact_budget() {
        let limiter = Arc::new(CredentialAdmission::new(4, 2));
        let barrier = Arc::new(std::sync::Barrier::new(17));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let (limiter, barrier) = (limiter.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let permit = limiter.try_acquire("a");
                    barrier.wait();
                    permit
                })
            })
            .collect();
        barrier.wait();
        let permits: Vec<_> = handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect();
        assert_eq!(permits.len(), 4);
        assert!(limiter.try_acquire("b").is_some());
        drop(permits);
        assert!(limiter.active.lock().unwrap().is_empty());
    }
}
