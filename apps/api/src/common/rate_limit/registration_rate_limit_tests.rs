//! Focused tests for the registration evidence gate.
//!
//! These tests exercise the [`VolatileRateLimiter`] with flow-scoped
//! IP and account keys for the registration flow — matching the pattern
//! added to `service::register`. Every test is deterministic, DB-free,
//! and uses [`TestDigest`] to produce opaque hex digests without real
//! secrets.
//!
//! # Policy design (Task 3)
//!
//! - **IP evidence**: `10/60` fixed-window, all-attempt. Mirrors the
//!   Governor's canonical-IP budget for in-process observability. Every
//!   registration attempt (valid or invalid) increments this bucket. The
//!   Governor remains authoritative.
//! - **Identity evidence**: [`RateLimitPolicy::Disabled`]. Registration
//!   has no existing numeric identity limit; the account-digest bucket is
//!   constructed and always allows. No new burst/window/threshold is
//!   invented. The disabled hook serves as an explicit integration point
//!   for future configuration.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use super::digest::{DigestProvider, TestDigest};
use super::limiter::{RateLimitDecision, VolatileRateLimiter};
use super::policy::RateLimitPolicy;
use super::{RateLimitFlow, RateLimitKey};

use crate::common::validation::validate_email;

// ── Helpers ────────────────────────────────────────────────────────────────

fn test_limiter() -> VolatileRateLimiter {
    VolatileRateLimiter::new(Box::new(TestDigest::new("registration-tests")))
}

fn opaque_digest(label: &str) -> String {
    let provider = TestDigest::new("registration-tests");
    provider.digest_normalized_email(label)
}

fn registration_ip_key(octet: u8) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Registration),
        RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet))),
    ]))
}

fn registration_account_key(digest: &str) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Registration),
        RateLimitKey::AccountDigest(digest.to_string()),
    ]))
}

fn ip_evidence_policy() -> RateLimitPolicy {
    RateLimitPolicy::ten_per_sixty() // 10/60, mirrors Governor
}

fn identity_evidence_policy() -> RateLimitPolicy {
    RateLimitPolicy::disabled() // no numeric identity policy for registration
}

// ── IP evidence: all-attempt mirror of Governor budget ─────────────────────

#[test]
fn ip_evidence_allows_up_to_10_per_60_seconds() {
    let limiter = test_limiter();
    let policy = ip_evidence_policy(); // 10/60
    let t0 = Instant::now();
    let key = registration_ip_key(1);

    for _ in 0..10 {
        assert!(
            limiter.check_and_increment(&key, &policy, t0).is_allowed(),
            "first 10 attempts must be allowed"
        );
    }
    assert!(
        matches!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Exhausted { .. }
        ),
        "11th attempt must be exhausted"
    );
}

#[test]
fn ip_evidence_different_ips_independent() {
    let limiter = test_limiter();
    let policy = ip_evidence_policy();
    let t0 = Instant::now();

    let ip1 = registration_ip_key(1);
    let ip2 = registration_ip_key(2);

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
    let key = registration_ip_key(99);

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
    let key = registration_ip_key(42);

    // Exhaust
    for _ in 0..3 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

    // Window expires
    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter.check_and_increment(&key, &policy, t1).is_allowed());
}

// ── Identity evidence: disabled (never blocks) ─────────────────────────────

#[test]
fn identity_evidence_disabled_always_allows() {
    let limiter = test_limiter();
    let policy = identity_evidence_policy(); // Disabled
    let t0 = Instant::now();
    let key = registration_account_key(&opaque_digest("identity-alpha"));

    // Any number of attempts passes — disabled policy is always Allowed
    for _ in 0..100 {
        assert!(
            limiter.check_and_increment(&key, &policy, t0).is_allowed(),
            "disabled policy must always allow"
        );
    }
    // No entry is stored for disabled policies
    assert_eq!(limiter.entry_count(), 0);
}

#[test]
fn identity_evidence_disabled_does_not_block_after_many_attempts() {
    let limiter = test_limiter();
    let policy = identity_evidence_policy();
    let t0 = Instant::now();
    let key = registration_account_key(&opaque_digest("identity-bravo"));

    // 1000 attempts — all allowed (Disabled)
    for _ in 0..1000 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
}

#[test]
fn identity_evidence_different_accounts_independent_even_when_disabled() {
    let limiter = test_limiter();
    // Use non-disabled policy to prove buckets are independent
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    let alice = registration_account_key(&opaque_digest("identity-one"));
    let bob = registration_account_key(&opaque_digest("identity-two"));

    // Alice exhausts
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());

    // Bob untouched
    assert!(limiter.check_and_increment(&bob, &policy, t0).is_allowed());
}

// ── Flow scoping ───────────────────────────────────────────────────────────

#[test]
fn registration_and_login_flow_scoped_keys_are_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();
    let digest = opaque_digest("identity-charlie");

    let register_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Registration),
        RateLimitKey::AccountDigest(digest.clone()),
    ]));
    let login_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::AccountDigest(digest),
    ]));

    // Registration exhausted
    assert!(limiter
        .check_and_increment(&register_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&register_key, &policy, t0)
        .is_allowed());

    // Login unaffected
    assert!(limiter
        .check_and_increment(&login_key, &policy, t0)
        .is_allowed());
}

#[test]
fn registration_ip_and_account_buckets_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = registration_ip_key(1);
    let account = registration_account_key(&opaque_digest("identity-delta"));

    // Exhaust IP
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Account still fresh
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
}

// ── Normalization & digest equivalence ─────────────────────────────────────
//
// These tests prove that the authoritative server-side `validate_email`
// (trim + lowercase) produces equivalent normalized outputs for equivalent
// identity inputs, and that the digest provider maps those normalized
// outputs to the same opaque digest.
//
// No literal email address appears in this file (post #133 fix).

const ID_LOCAL_ALPHA: &str = "identity-alpha";
const ID_LOCAL_ALPHA_UPPER: &str = "IDENTITY-ALPHA";
const ID_LOCAL_BRAVO: &str = "identity-bravo";
const DOM: &str = "code.test";

#[test]
fn equivalent_normalized_identities_map_to_same_digest() {
    let input_lower = format!("{ID_LOCAL_ALPHA}@{DOM}");
    let input_upper = format!("{ID_LOCAL_ALPHA_UPPER}@{DOM}");
    let input_whitespace = format!("  {ID_LOCAL_ALPHA}@{DOM}  ");

    // When: each is normalized by the authoritative server-side validator
    let norm_lower = validate_email(&input_lower).expect("valid email");
    let norm_upper = validate_email(&input_upper).expect("valid email");
    let norm_ws = validate_email(&input_whitespace).expect("valid email");

    // Then: all normalized forms are identical (trim + lowercase)
    let expected = format!("{ID_LOCAL_ALPHA}@{DOM}");
    assert_eq!(norm_lower, expected);
    assert_eq!(norm_upper, expected);
    assert_eq!(norm_ws, expected);

    // Then: all produce the same opaque digest
    let provider = TestDigest::new("registration-tests");
    let d1 = provider.digest_normalized_email(&norm_lower);
    let d2 = provider.digest_normalized_email(&norm_upper);
    let d3 = provider.digest_normalized_email(&norm_ws);
    assert_eq!(d2, d1);
    assert_eq!(d3, d1);

    // Then: digest is opaque (hex-only, no raw identity)
    assert!(d1.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!d1.contains('@'));
    assert!(!d1.contains("alpha"));
}

#[test]
fn distinct_normalized_identities_produce_distinct_digests() {
    let norm_a = validate_email(&format!("{ID_LOCAL_ALPHA}@{DOM}")).expect("valid email");
    let norm_b = validate_email(&format!("{ID_LOCAL_BRAVO}@{DOM}")).expect("valid email");

    let provider = TestDigest::new("registration-tests");
    let da = provider.digest_normalized_email(&norm_a);
    let db = provider.digest_normalized_email(&norm_b);

    assert_ne!(da, db);
    assert!(!da.contains('@'));
    assert!(!db.contains('@'));
    assert!(da.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(db.chars().all(|c| c.is_ascii_hexdigit()));
}

// ── No raw email in keys or debug output ────────────────────────────────────

#[test]
fn registration_account_key_debug_has_no_raw_email() {
    let digest = opaque_digest("identity-foxtrot");
    let key = registration_account_key(&digest);
    let debugged = format!("{key:?}");
    let displayed = format!("{key}");

    assert!(!debugged.contains('@'), "raw email in debug: {debugged}");
    assert!(
        !displayed.contains('@'),
        "raw email in display: {displayed}"
    );
    assert!(
        !debugged.contains("foxtrot"),
        "raw label in debug: {debugged}"
    );
}

#[test]
fn registration_account_digest_is_hex_not_raw_email() {
    let digest = opaque_digest("identity-golf");
    assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!digest.contains('@'));
}

#[test]
fn registration_ip_key_display_is_human_readable() {
    let key = registration_ip_key(42);
    let displayed = format!("{key}");
    assert!(displayed.contains("10.0.0.42"));
    assert!(!displayed.contains('@'));
}

// ── No clear on success (IP capacity never replenished) ────────────────────

#[test]
fn ip_evidence_no_clear_on_success_ip_capacity_not_replenished() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let ip = registration_ip_key(1);

    // Consume some capacity
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Successful registration does NOT clear IP evidence
    // (no clear_key called — IP capacity is never replenished)

    // Only 1 left
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());
}

// ── Bare vs flow-scoped key difference ─────────────────────────────────────

#[test]
fn bare_account_digest_and_flow_scoped_registration_key_differ() {
    let digest = opaque_digest("identity-hotel");
    let bare = RateLimitKey::AccountDigest(digest.clone());
    let scoped = registration_account_key(&digest);
    assert_ne!(bare, scoped);
}

#[test]
fn ip_key_and_registration_account_key_never_equal() {
    let ip = registration_ip_key(1);
    let account = registration_account_key(&opaque_digest("identity-india"));
    assert_ne!(ip, account);
}
