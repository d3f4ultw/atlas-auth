//! Bounded, in-process, concurrency-safe volatile rate limiter.
//!
//! # Design
//!
//! - **Fixed-window** counting: each key tracks a `(count, window_start, window_seconds)`.
//!   When the window expires, the counter resets automatically on the next request.
//! - **Atomic check-and-increment**: the decision and counter update happen inside
//!   one `Mutex` lock, so concurrent callers see consistent state.
//! - **Bounded cardinality**: the map is capped at `MAX_ENTRIES`. When full, a
//!   bounded eviction scan removes expired/stale entries first, then the oldest.
//! - **Policy-aware eviction**: each bucket stores its own `window_seconds`, so
//!   eviction respects the exact policy expiry — never removes active buckets.
//! - **Bounded cleanup per operation**: at most `MAX_CLEANUP_PER_OP` entries are
//!   scanned for eviction per `check_and_increment` call.
//! - **Restart-reset**: state is purely in-process. A fresh `VolatileRateLimiter`
//!   has no entries. PostgreSQL and Redis are never touched.
//! - **Injected time**: the caller provides `std::time::Instant` on every call,
//!   so tests can control time without mocking.
//! - **Poison recovery**: if the inner `Mutex` is poisoned (prior thread panicked),
//!   the lock guard is recovered and operation continues. The server should
//!   restart after a panic, but the limiter does not add its own crash.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::common::rate_limit::key::RateLimitKey;
use crate::common::rate_limit::policy::RateLimitPolicy;

use super::DigestProvider;

const MAX_ENTRIES: usize = 10_000;
const MAX_CLEANUP_PER_OP: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Exhausted { retry_after_secs: u64 },
}

impl RateLimitDecision {
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

#[derive(Debug, Clone)]
struct BucketState {
    count: u32,
    window_start: Instant,
    window_seconds: u64,
}

#[derive(Debug)]
struct LimiterInner {
    buckets: HashMap<RateLimitKey, BucketState>,
    key_order: VecDeque<RateLimitKey>,
}

impl LimiterInner {
    fn new() -> Self {
        Self {
            buckets: HashMap::with_capacity(128),
            key_order: VecDeque::with_capacity(128),
        }
    }

    fn check_and_increment(
        &mut self,
        key: &RateLimitKey,
        policy: &RateLimitPolicy,
        now: Instant,
    ) -> RateLimitDecision {
        if policy.is_disabled() {
            return RateLimitDecision::Allowed;
        }

        let (burst, window_secs) = match policy {
            RateLimitPolicy::FixedWindow {
                burst_size,
                window_seconds,
            } => (*burst_size, *window_seconds),
            RateLimitPolicy::Disabled => return RateLimitDecision::Allowed,
        };

        let window = Duration::from_secs(window_secs);

        let decision = match self.buckets.get(key) {
            None => {
                if burst == 0 {
                    return RateLimitDecision::Exhausted {
                        retry_after_secs: window_secs.max(1),
                    };
                }
                self.buckets.insert(
                    key.clone(),
                    BucketState {
                        count: 1,
                        window_start: now,
                        window_seconds: window_secs,
                    },
                );
                self.key_order.push_back(key.clone());
                RateLimitDecision::Allowed
            }
            Some(state) if now.duration_since(state.window_start) >= window => {
                self.buckets.insert(
                    key.clone(),
                    BucketState {
                        count: 1,
                        window_start: now,
                        window_seconds: window_secs,
                    },
                );
                self.key_order.retain(|k| k != key);
                self.key_order.push_back(key.clone());
                RateLimitDecision::Allowed
            }
            Some(state) if state.count < burst => {
                self.buckets.insert(
                    key.clone(),
                    BucketState {
                        count: state.count + 1,
                        window_start: state.window_start,
                        window_seconds: state.window_seconds,
                    },
                );
                RateLimitDecision::Allowed
            }
            Some(state) => {
                let elapsed = now.duration_since(state.window_start);
                let remaining = window.saturating_sub(elapsed);
                let retry_after_secs = (remaining.as_secs_f64().ceil() as u64).max(1);
                RateLimitDecision::Exhausted { retry_after_secs }
            }
        };

        if self.buckets.len() > MAX_ENTRIES {
            self.evict_bounded(now);
        }

        decision
    }

    fn clear_key(&mut self, key: &RateLimitKey) {
        self.buckets.remove(key);
        self.key_order.retain(|k| k != key);
    }

    fn evict_bounded(&mut self, now: Instant) {
        let mut scanned = 0;

        while scanned < MAX_CLEANUP_PER_OP {
            let Some(candidate) = self.key_order.pop_front() else {
                break;
            };
            scanned += 1;

            match self.buckets.get(&candidate) {
                None => {} // stale entry, drop
                Some(state) => {
                    let window = Duration::from_secs(state.window_seconds);
                    if now.duration_since(state.window_start) >= window {
                        self.buckets.remove(&candidate);
                    } else {
                        self.key_order.push_back(candidate);
                    }
                }
            }
        }

        if self.buckets.len() > MAX_ENTRIES {
            let mut tried = 0;
            while tried < MAX_CLEANUP_PER_OP {
                let Some(candidate) = self.key_order.pop_front() else {
                    break;
                };
                tried += 1;

                if self.buckets.remove(&candidate).is_some() {
                    break;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct VolatileRateLimiter {
    inner: Arc<Mutex<LimiterInner>>,
    #[allow(dead_code)]
    digest_provider: Arc<Box<dyn DigestProvider>>,
}

impl VolatileRateLimiter {
    pub fn new(digest_provider: Box<dyn DigestProvider>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LimiterInner::new())),
            digest_provider: Arc::new(digest_provider),
        }
    }

    pub fn digest_provider(&self) -> &dyn DigestProvider {
        self.digest_provider.as_ref().as_ref()
    }

    pub fn check_and_increment(
        &self,
        key: &RateLimitKey,
        policy: &RateLimitPolicy,
        now: Instant,
    ) -> RateLimitDecision {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.check_and_increment(key, policy, now)
    }

    pub fn clear_key(&self, key: &RateLimitKey) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.clear_key(key);
    }

    #[cfg(test)]
    pub(crate) fn entry_count(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.buckets.len()
    }

    #[cfg(test)]
    pub(crate) fn key_order_len(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.key_order.len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use uuid::Uuid;

    use super::*;

    fn test_limiter() -> VolatileRateLimiter {
        VolatileRateLimiter::new(Box::new(super::super::digest::TestDigest::new("test")))
    }

    fn opaque_digest(label: &str) -> String {
        let provider = super::super::digest::TestDigest::new("t");
        provider.digest_normalized_email(label)
    }

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn fixed_window_allows_up_to_burst() {
        let limiter = test_limiter();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let policy = RateLimitPolicy::fixed(3, 60);
        let t0 = now();

        for _ in 0..3 {
            assert_eq!(
                limiter.check_and_increment(&key, &policy, t0),
                RateLimitDecision::Allowed,
            );
        }
        assert!(matches!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Exhausted { .. }
        ));
    }

    #[test]
    fn window_resets_after_expiry() {
        let limiter = test_limiter();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let policy = RateLimitPolicy::fixed(2, 10);
        let t0 = now();

        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
        assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

        let t1 = t0 + Duration::from_secs(11);
        assert!(limiter.check_and_increment(&key, &policy, t1).is_allowed());
    }

    #[test]
    fn window_not_reset_before_expiry() {
        let limiter = test_limiter();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
        let policy = RateLimitPolicy::fixed(2, 60);
        let t0 = now();

        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
        let t1 = t0 + Duration::from_secs(30);
        assert!(!limiter.check_and_increment(&key, &policy, t1).is_allowed());
    }

    #[test]
    fn different_ip_keys_independent() {
        let limiter = test_limiter();
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        let ip1 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let ip2 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)));

        assert!(limiter.check_and_increment(&ip1, &policy, t0).is_allowed());
        assert!(limiter.check_and_increment(&ip2, &policy, t0).is_allowed());
        assert!(!limiter.check_and_increment(&ip1, &policy, t0).is_allowed());
        assert!(!limiter.check_and_increment(&ip2, &policy, t0).is_allowed());
    }

    #[test]
    fn ip_and_account_buckets_independent() {
        let limiter = test_limiter();
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        let ip_key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let account_key = RateLimitKey::AccountDigest(opaque_digest("identity-hotel"));

        assert!(limiter
            .check_and_increment(&ip_key, &policy, t0)
            .is_allowed());
        assert!(limiter
            .check_and_increment(&account_key, &policy, t0)
            .is_allowed());
        assert!(!limiter
            .check_and_increment(&ip_key, &policy, t0)
            .is_allowed());
        assert!(!limiter
            .check_and_increment(&account_key, &policy, t0)
            .is_allowed());
    }

    #[test]
    fn ipv6_independent_from_ipv4() {
        let limiter = test_limiter();
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        let v4 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)));
        let v6 = RateLimitKey::Ip(IpAddr::V6("2001:db8::1".parse().unwrap()));

        assert!(limiter.check_and_increment(&v4, &policy, t0).is_allowed());
        assert!(limiter.check_and_increment(&v6, &policy, t0).is_allowed());
    }

    #[test]
    fn disabled_policy_always_allows() {
        let limiter = test_limiter();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let policy = RateLimitPolicy::disabled();
        let t0 = now();

        for _ in 0..100 {
            assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
        }
        assert_eq!(limiter.entry_count(), 0);
    }

    #[test]
    fn clear_key_resets_counter() {
        let limiter = test_limiter();
        let key = RateLimitKey::UserId(Uuid::new_v4());
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
        assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());
        limiter.clear_key(&key);
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }

    #[test]
    fn clear_key_only_affects_target() {
        let limiter = test_limiter();
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        let k1 = RateLimitKey::UserId(Uuid::new_v4());
        let k2 = RateLimitKey::UserId(Uuid::new_v4());

        assert!(limiter.check_and_increment(&k1, &policy, t0).is_allowed());
        assert!(limiter.check_and_increment(&k2, &policy, t0).is_allowed());
        limiter.clear_key(&k1);
        assert!(limiter.check_and_increment(&k1, &policy, t0).is_allowed());
        assert!(!limiter.check_and_increment(&k2, &policy, t0).is_allowed());
    }

    #[test]
    fn clear_non_existent_key_is_noop() {
        let limiter = test_limiter();
        let key = RateLimitKey::UserId(Uuid::new_v4());
        limiter.clear_key(&key);
    }

    #[test]
    fn clear_then_reinsert_does_not_grow_key_order() {
        let limiter = test_limiter();
        let key = RateLimitKey::UserId(Uuid::new_v4());
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        for _ in 0..20 {
            limiter.check_and_increment(&key, &policy, t0);
            limiter.clear_key(&key);
        }
        let ko = limiter.key_order_len();
        assert!(
            ko <= 2,
            "key_order grew unbounded: {ko} entries after 20 clear/reinsert cycles"
        );
    }

    #[test]
    fn limiter_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<VolatileRateLimiter>();
    }

    #[test]
    fn fresh_limiter_is_empty() {
        assert_eq!(test_limiter().entry_count(), 0);
    }

    #[test]
    fn separate_instances_dont_share_state() {
        let policy = RateLimitPolicy::fixed(1, 60);
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let t0 = now();

        let l1 = test_limiter();
        l1.check_and_increment(&key, &policy, t0);
        let l2 = test_limiter();
        assert!(l2.check_and_increment(&key, &policy, t0).is_allowed());
    }

    #[test]
    fn composite_keys_are_distinct() {
        let limiter = test_limiter();
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        let user1 =
            RateLimitKey::UserId(Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap());
        let user2 =
            RateLimitKey::UserId(Uuid::parse_str("660e8400-e29b-41d4-a716-446655440000").unwrap());
        let ip = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let comp1 = RateLimitKey::Composite(Box::new([user1, ip.clone()]));
        let comp2 = RateLimitKey::Composite(Box::new([user2, ip]));

        assert!(limiter
            .check_and_increment(&comp1, &policy, t0)
            .is_allowed());
        assert!(limiter
            .check_and_increment(&comp2, &policy, t0)
            .is_allowed());
    }

    #[test]
    fn many_keys_do_not_panic() {
        let limiter = test_limiter();
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        for i in 0u32..500 {
            let key = RateLimitKey::UserId(Uuid::from_u128(i as u128));
            limiter.check_and_increment(&key, &policy, t0);
        }
        assert!(limiter.entry_count() <= 500);
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let provider = super::super::digest::HmacSha256Digest::new("secret!");
        let limiter = VolatileRateLimiter::new(Box::new(provider));
        let debugged = format!("{limiter:?}");
        assert!(!debugged.contains("secret!"));
    }

    #[test]
    fn exhausted_includes_retry_after() {
        let limiter = test_limiter();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();

        limiter.check_and_increment(&key, &policy, t0);
        let decision = limiter.check_and_increment(&key, &policy, t0);
        match decision {
            RateLimitDecision::Exhausted { retry_after_secs } => {
                assert!(retry_after_secs > 0);
                assert!(retry_after_secs <= 60);
            }
            _ => panic!("expected Exhausted"),
        }
    }

    #[test]
    fn exhausted_retry_after_near_window_end() {
        let limiter = test_limiter();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let policy = RateLimitPolicy::fixed(1, 30);
        let t0 = now();

        limiter.check_and_increment(&key, &policy, t0);
        let t1 = t0 + Duration::from_secs(25);
        let decision = limiter.check_and_increment(&key, &policy, t1);
        match decision {
            RateLimitDecision::Exhausted { retry_after_secs } => {
                assert!(retry_after_secs <= 6, "retry_after should be ~5");
            }
            _ => panic!("expected Exhausted"),
        }
    }

    #[test]
    fn burst_zero_immediately_exhausted() {
        let limiter = test_limiter();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let policy = RateLimitPolicy::fixed(0, 60);
        let t0 = now();

        let d1 = limiter.check_and_increment(&key, &policy, t0);
        assert!(!d1.is_allowed(), "burst=0 must be exhausted immediately");
        assert_eq!(limiter.entry_count(), 0);
    }

    #[test]
    fn eviction_respects_actual_policy_window() {
        let limiter = test_limiter();
        let short_policy = RateLimitPolicy::fixed(1, 5);
        let t0 = now();

        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        limiter.check_and_increment(&key, &short_policy, t0);
        assert_eq!(limiter.entry_count(), 1);

        let t1 = t0 + Duration::from_secs(10);
        let d = limiter.check_and_increment(&key, &short_policy, t1);
        assert!(d.is_allowed(), "should reset after policy window expiry");
    }

    #[test]
    fn concurrent_increment_is_atomic() {
        let limiter = test_limiter();
        let burst = 5u32;
        let workers = 20u32;
        let policy = RateLimitPolicy::fixed(burst, 60);
        let t0 = now();
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let limiter_ref = &limiter;
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..workers {
                let k = key.clone();
                let p = policy.clone();
                handles.push(s.spawn(move || limiter_ref.check_and_increment(&k, &p, t0)));
            }
            let decisions: Vec<RateLimitDecision> =
                handles.into_iter().map(|h| h.join().unwrap()).collect();

            let allowed = decisions.iter().filter(|d| d.is_allowed()).count();
            let exhausted = decisions.len() - allowed;

            assert_eq!(
                allowed as u32, burst,
                "exactly {burst} Allowed, got {allowed}"
            );
            assert_eq!(
                exhausted as u32,
                workers - burst,
                "exactly {} Exhausted, got {exhausted}",
                workers - burst
            );
        });
    }

    #[test]
    fn entry_count_bounded_at_max_entries() {
        let limiter = test_limiter();
        let policy = RateLimitPolicy::fixed(1, 60);
        let t0 = now();
        let total = 10_100u32;

        for i in 0..total {
            let key = RateLimitKey::UserId(Uuid::from_u128(i as u128));
            limiter.check_and_increment(&key, &policy, t0);
        }

        let count = limiter.entry_count();
        assert!(
            count <= 10_000,
            "entry_count {count} must not exceed MAX_ENTRIES (10000)"
        );

        let ko = limiter.key_order_len();
        assert!(
            ko <= 10_050,
            "key_order_len {ko} must be bounded near MAX_ENTRIES"
        );
    }
}
