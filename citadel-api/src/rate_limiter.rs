// SPDX-License-Identifier: AGPL-3.0-or-later
// Additional permission: an OpenSSL/AWS-LC linking exception under AGPLv3 section 7 applies to this file; see LICENSE-EXCEPTION.
//! Process-local rate configuration, token budgets and budget-preserving cleanup.
//! HTTP ordering and authenticated identity remain the caller's responsibility.

use std::{collections::HashMap, net::IpAddr, time::Instant};
use tokio::sync::Mutex;

/// P003: Three-tier rate limiting to prevent distributed bypass attacks.
///
/// Three independent checks (ALL must pass):
/// 1. Per-IP rate limit (prevents single-IP flooding)
/// 2. Per-API-key rate limit (prevents key compromise abuse)
/// 3. Global system rate limit (prevents total system overload)
///
/// Attacker with 1000 IPs still hits per-key and global limits.
pub(super) struct RateLimiter {
    pub(super) ip_buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
    pub(super) key_buckets: Mutex<HashMap<String, TokenBucket>>, // P003: Per-key limiting
    pub(super) global_bucket: Mutex<TokenBucket>,                // P003: Global limiting
    pub(super) rps_per_ip: f64,
    pub(super) rps_per_key: f64, // P003
    pub(super) rps_global: f64,  // P003
    pub(super) burst: u32,
    // Bound identity tracking independently of the periodic idle cleanup.
    pub(super) max_bucket_entries: usize,
}

pub(super) struct TokenBucket {
    pub(super) tokens: f64,
    pub(super) last_refill: Instant,
}

pub(super) fn valid_rate(rate: f64) -> bool {
    rate.is_finite() && rate >= 0.0 && (rate * 50.0).is_finite()
}

pub(super) fn rate_limit_config(
    rate: Result<String, std::env::VarError>,
    burst: Result<String, std::env::VarError>,
) -> Result<(f64, u32), &'static str> {
    let rate = match rate {
        Err(std::env::VarError::NotPresent) => 20.0,
        Ok(value) => value
            .parse::<f64>()
            .map_err(|_| "invalid CITADEL_RATE_LIMIT_RPS")?,
        Err(_) => return Err("invalid CITADEL_RATE_LIMIT_RPS encoding"),
    };
    if !valid_rate(rate) {
        return Err("CITADEL_RATE_LIMIT_RPS must be nonnegative with finite tier rates");
    }
    let burst = match burst {
        Err(std::env::VarError::NotPresent) => 50,
        Ok(value) => value
            .parse::<u32>()
            .map_err(|_| "invalid CITADEL_RATE_LIMIT_BURST")?,
        Err(_) => return Err("invalid CITADEL_RATE_LIMIT_BURST encoding"),
    };
    Ok((rate, burst))
}

impl RateLimiter {
    /// P003: Initialize three-tier rate limiter.
    ///
    /// rps_per_ip: requests/sec allowed per IP (default: 20)
    /// rps_per_key: requests/sec allowed per API key (default: 100)
    /// rps_global: requests/sec allowed system-wide (default: 1000)
    pub(super) fn new(rps_per_ip: f64, burst: u32) -> Self {
        assert!(valid_rate(rps_per_ip), "invalid rate limiter configuration");
        let rps_per_key = rps_per_ip * 5.0; // Authenticated keys get 5x per-IP limit
        let rps_global = rps_per_ip * 50.0; // Global limit = 50x per-IP

        Self {
            ip_buckets: Mutex::new(HashMap::new()),
            key_buckets: Mutex::new(HashMap::new()),
            global_bucket: Mutex::new(TokenBucket {
                tokens: f64::from(burst) * 10.0, // Global burst is 10x larger
                last_refill: Instant::now(),
            }),
            rps_per_ip,
            rps_per_key,
            rps_global,
            burst,
            max_bucket_entries: 10_000,
        }
    }

    /// Charge IP and global admission once, before authentication.
    /// Denied requests retain charges already made by an earlier tier.
    pub(super) async fn check_ingress(&self, ip: IpAddr) -> bool {
        // Check 1: Per-IP bucket
        {
            let mut buckets = self.ip_buckets.lock().await;
            // Sample under the lock so queued requests cannot regress refill time.
            let now = Instant::now();
            if !buckets.contains_key(&ip) && buckets.len() >= self.max_bucket_entries {
                return false;
            }
            let bucket = buckets.entry(ip).or_insert(TokenBucket {
                tokens: self.burst as f64,
                last_refill: now,
            });

            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.tokens = (bucket.tokens + elapsed * self.rps_per_ip).min(self.burst as f64);
            bucket.last_refill = now;

            if bucket.tokens < 1.0 {
                return false; // IP limit exceeded
            }
            bucket.tokens -= 1.0;
        }

        // Check 3: Global system bucket
        {
            let mut bucket = self.global_bucket.lock().await;
            let now = Instant::now();
            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.tokens =
                (bucket.tokens + elapsed * self.rps_global).min(f64::from(self.burst) * 10.0);
            bucket.last_refill = now;

            if bucket.tokens < 1.0 {
                return false; // Global limit exceeded
            }
            bucket.tokens -= 1.0;
        }

        true
    }

    /// Charge only the authenticated credential; ingress has already been charged.
    pub(super) async fn check_credential(&self, key: &str) -> bool {
        {
            let mut buckets = self.key_buckets.lock().await;
            let now = Instant::now();
            if !buckets.contains_key(key) && buckets.len() >= self.max_bucket_entries {
                return false;
            }
            let bucket = buckets.entry(key.to_string()).or_insert(TokenBucket {
                tokens: f64::from(self.burst) * 5.0, // Larger burst for authenticated requests
                last_refill: now,
            });

            let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
            bucket.tokens =
                (bucket.tokens + elapsed * self.rps_per_key).min(f64::from(self.burst) * 5.0);
            bucket.last_refill = now;

            if bucket.tokens < 1.0 {
                return false; // Key limit exceeded
            }
            bucket.tokens -= 1.0;
        }

        true
    }
}

pub(super) async fn cleanup_rate_limiter(limiter: &RateLimiter) {
    // Evict only when recreating a full bucket cannot restore a depleted budget.
    fn retain(bucket: &TokenBucket, rate: f64, capacity: f64) -> bool {
        let elapsed = bucket.last_refill.elapsed().as_secs_f64();
        elapsed < 300.0 || bucket.tokens + elapsed * rate < capacity
    }
    let mut ip_buckets = limiter.ip_buckets.lock().await;
    ip_buckets.retain(|_, bucket| retain(bucket, limiter.rps_per_ip, f64::from(limiter.burst)));
    drop(ip_buckets);
    let mut key_buckets = limiter.key_buckets.lock().await;
    key_buckets
        .retain(|_, bucket| retain(bucket, limiter.rps_per_key, f64::from(limiter.burst) * 5.0));
}
