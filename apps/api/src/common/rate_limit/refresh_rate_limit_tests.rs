//! Focused tests for the refresh token-family identity rate-limit pattern.
//!
//! These tests exercise the [`VolatileRateLimiter`] with flow-scoped
//! IP and token-family keys for the refresh flow — matching the pattern
//! added to `service::refresh`. Every test is deterministic, DB-free,
//! and uses [`TestDigest`] to produce opaque hex digests without real
//! secrets.
//!
//! # Policy design (Task 4)
//!
//! - **IP evidence**: `10/60` fixed-window, all-attempt. Mirrors the
//!   Governor's canonical-IP budget for in-process observability. Every
//!   refresh attempt (valid and invalid) increments this bucket. The
//!   Governor remains authoritative.
//! - **Token-family identity evidence**: `10/60` fixed-window. Only
//!   failures after safe DB row resolution (expired, reuse, session-missing)
//!   increment this bucket. The identity is keyed on the opaque
//!   `token_family_id` UUID — never the raw token or hash.
//! - **Unresolvable raw tokens**: IP-only. No identity key is constructed
//!   because no `token_family_id` or `session_id` is available.
//! - **Valid rotation**: clears only the matching token-family identity
//!   key. Never clears the IP evidence bucket or login account bucket.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};
use uuid::Uuid;

use super::digest::DigestProvider;
use super::digest::TestDigest;
use super::limiter::{RateLimitDecision, VolatileRateLimiter};
use super::policy::RateLimitPolicy;
use super::{RateLimitFlow, RateLimitKey};

// ── Helpers ────────────────────────────────────────────────────────────────

fn test_limiter() -> VolatileRateLimiter {
    VolatileRateLimiter::new(Box::new(TestDigest::new("refresh-tests")))
}

fn refresh_ip_key(octet: u8) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Refresh),
        RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet))),
    ]))
}

fn refresh_family_key(family_id: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Refresh),
        RateLimitKey::TokenFamily(family_id),
    ]))
}

fn ip_evidence_policy() -> RateLimitPolicy {
    RateLimitPolicy::ten_per_sixty() // 10/60, mirrors Governor
}

fn identity_policy() -> RateLimitPolicy {
    RateLimitPolicy::ten_per_sixty() // 10/60 for token-family failures
}

fn family_id_a() -> Uuid {
    Uuid::parse_str("a1a1a1a1-0000-4000-8000-000000000001").unwrap()
}

fn family_id_b() -> Uuid {
    Uuid::parse_str("b2b2b2b2-0000-4000-8000-000000000002").unwrap()
}

// ── IP evidence: all-attempt mirror of Governor budget ─────────────────────

#[test]
fn ip_evidence_allows_up_to_10_per_60_seconds() {
    let limiter = test_limiter();
    let policy = ip_evidence_policy(); // 10/60
    let t0 = Instant::now();
    let key = refresh_ip_key(1);

    for _ in 0..10 {
        assert!(
            limiter.check_and_increment(&key, &policy, t0).is_allowed(),
            "first 10 refresh attempts must be allowed"
        );
    }
    assert!(
        matches!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Exhausted { .. }
        ),
        "11th refresh attempt must be exhausted"
    );
}

#[test]
fn ip_evidence_different_ips_independent() {
    let limiter = test_limiter();
    let policy = ip_evidence_policy();
    let t0 = Instant::now();

    let ip1 = refresh_ip_key(1);
    let ip2 = refresh_ip_key(2);

    // Exhaust IP 1
    for _ in 0..10 {
        limiter.check_and_increment(&ip1, &policy, t0);
    }
    assert!(!limiter.check_and_increment(&ip1, &policy, t0).is_allowed());

    // IP 2 still has full capacity
    assert!(limiter.check_and_increment(&ip2, &policy, t0).is_allowed());
}

#[test]
fn ip_evidence_exhaustion_includes_retry_after() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 30);
    let t0 = Instant::now();
    let key = refresh_ip_key(99);

    limiter.check_and_increment(&key, &policy, t0);
    let decision = limiter.check_and_increment(&key, &policy, t0);
    match decision {
        RateLimitDecision::Exhausted { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 30);
        }
        _ => panic!("expected Exhausted"),
    }
}

#[test]
fn ip_evidence_window_resets_after_expiry() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 10);
    let t0 = Instant::now();
    let key = refresh_ip_key(42);

    // Exhaust
    for _ in 0..3 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

    // Window expires
    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter.check_and_increment(&key, &policy, t1).is_allowed());
}

// ── Token-family identity: failure isolation ───────────────────────────────

#[test]
fn family_identity_allows_up_to_10_failures_per_60_seconds() {
    let limiter = test_limiter();
    let policy = identity_policy(); // 10/60
    let t0 = Instant::now();
    let key = refresh_family_key(family_id_a());

    for _ in 0..10 {
        assert!(
            limiter.check_and_increment(&key, &policy, t0).is_allowed(),
            "first 10 family failures must be allowed"
        );
    }
    assert!(
        matches!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Exhausted { .. }
        ),
        "11th family failure must be exhausted"
    );
}

#[test]
fn two_families_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let fam_a = refresh_family_key(family_id_a());
    let fam_b = refresh_family_key(family_id_b());

    // Family A exhausts
    for _ in 0..3 {
        assert!(limiter
            .check_and_increment(&fam_a, &policy, t0)
            .is_allowed());
    }
    assert!(!limiter
        .check_and_increment(&fam_a, &policy, t0)
        .is_allowed());

    // Family B untouched
    assert!(limiter
        .check_and_increment(&fam_b, &policy, t0)
        .is_allowed());
}

#[test]
fn one_family_from_multiple_ips_converges_on_single_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let family = refresh_family_key(family_id_a());

    // Two hits on the same family bucket (arriving from any IP)
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
}

#[test]
fn family_identity_exhaustion_does_not_affect_ip_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let family = refresh_family_key(family_id_a());
    let ip = refresh_ip_key(42);

    // Exhaust family
    for _ in 0..3 {
        limiter.check_and_increment(&family, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());

    // IP still has full capacity
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
}

#[test]
fn ip_evidence_and_family_identity_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = refresh_ip_key(1);
    let family = refresh_family_key(family_id_a());

    // Exhaust IP
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Family still fresh
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
}

// ── Clear on success: only matching identity, never IP ─────────────────────

#[test]
fn clear_key_resets_family_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let family = refresh_family_key(family_id_a());

    // Accumulate some failures
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());

    // Clear on valid rotation
    limiter.clear_key(&family);

    // Fresh capacity
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_key_only_affects_matching_family() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let fam_a = refresh_family_key(family_id_a());
    let fam_b = refresh_family_key(family_id_b());

    // Both accumulate failures
    assert!(limiter
        .check_and_increment(&fam_a, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&fam_b, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&fam_b, &policy, t0)
        .is_allowed());

    // Family A succeeds — clears only its bucket
    limiter.clear_key(&fam_a);

    // Family A: fresh
    assert!(limiter
        .check_and_increment(&fam_a, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&fam_a, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&fam_a, &policy, t0)
        .is_allowed());

    // Family B: still has 2 failures, 1 left
    assert!(limiter
        .check_and_increment(&fam_b, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&fam_b, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_key_does_not_affect_ip_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = refresh_ip_key(99);
    let family = refresh_family_key(family_id_a());

    // Exhaust IP bucket
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Also track family
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());

    // Clear family (valid rotation) — must NOT clear IP
    limiter.clear_key(&family);

    // IP still exhausted
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Family reset
    assert!(limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());
}

// ── No clear on success (IP capacity never replenished) ────────────────────

#[test]
fn ip_evidence_no_clear_on_success_ip_capacity_not_replenished() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let ip = refresh_ip_key(1);

    // Consume some capacity
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Valid rotation does NOT clear IP evidence
    // (no clear_key called for IP — IP capacity is never replenished)

    // Only 1 left
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());
}

// ── Flow scoping ───────────────────────────────────────────────────────────

#[test]
fn refresh_and_login_flow_scoped_keys_are_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    let refresh_key = refresh_ip_key(1);
    let login_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
    ]));

    // Refresh exhausted
    assert!(limiter
        .check_and_increment(&refresh_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&refresh_key, &policy, t0)
        .is_allowed());

    // Login unaffected
    assert!(limiter
        .check_and_increment(&login_key, &policy, t0)
        .is_allowed());
}

#[test]
fn refresh_family_and_login_account_independent() {
    let limiter = test_limiter();
    let provider = TestDigest::new("refresh-tests");
    let digest = provider.digest_normalized_email("identity-refresh-test");

    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    let refresh_family = refresh_family_key(family_id_a());
    let login_account = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::AccountDigest(digest),
    ]));

    // Refresh family exhausted
    assert!(limiter
        .check_and_increment(&refresh_family, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&refresh_family, &policy, t0)
        .is_allowed());

    // Login account unaffected
    assert!(limiter
        .check_and_increment(&login_account, &policy, t0)
        .is_allowed());
}

// ── Window expiry for family identity ──────────────────────────────────────

#[test]
fn family_bucket_resets_after_window_expiry() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 10);
    let t0 = Instant::now();
    let family = refresh_family_key(family_id_a());

    // Exhaust
    for _ in 0..3 {
        assert!(limiter
            .check_and_increment(&family, &policy, t0)
            .is_allowed());
    }
    assert!(!limiter
        .check_and_increment(&family, &policy, t0)
        .is_allowed());

    // Window expires
    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter
        .check_and_increment(&family, &policy, t1)
        .is_allowed());
}

#[test]
fn family_exhaustion_includes_retry_after() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 30);
    let t0 = Instant::now();
    let family = refresh_family_key(family_id_a());

    limiter.check_and_increment(&family, &policy, t0);
    let decision = limiter.check_and_increment(&family, &policy, t0);
    match decision {
        RateLimitDecision::Exhausted { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 30);
        }
        _ => panic!("expected Exhausted"),
    }
}

// ── No raw token material in keys or debug output ──────────────────────────

#[test]
fn family_key_debug_is_opaque_uuid_only() {
    let key = refresh_family_key(family_id_a());
    let debugged = format!("{key:?}");
    let displayed = format!("{key}");

    // Composite debug shows count only — no child details
    assert!(!debugged.contains('@'), "unexpected @ in debug: {debugged}");
    assert!(
        !debugged.contains("token"),
        "raw 'token' in debug: {debugged}"
    );

    // Display shows the full composite: flow name + token-family UUID
    assert!(
        !displayed.contains('@'),
        "unexpected @ in display: {displayed}"
    );
    assert!(
        displayed.contains("refresh"),
        "missing flow name in display"
    );
    assert!(
        displayed.contains("token_family"),
        "missing token_family in display"
    );
}

#[test]
fn ip_key_never_equals_family_key() {
    let ip = refresh_ip_key(1);
    let family = refresh_family_key(family_id_a());
    assert_ne!(ip, family);
}

#[test]
fn bare_token_family_and_flow_scoped_differ() {
    let fid = family_id_a();
    let bare = RateLimitKey::TokenFamily(fid);
    let scoped = refresh_family_key(fid);
    assert_ne!(bare, scoped);
}
