//! Focused tests for the login credential-failure rate-limit pattern.
//!
//! These tests exercise the [`VolatileRateLimiter`] with flow-scoped
//! account keys and the `10/60` policy — the exact combination used by
//! the login service.  Every test is deterministic, DB-free, and uses
//! [`TestDigest`] to produce opaque hex digests without real secrets.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use super::digest::DigestProvider;
use super::digest::TestDigest;
use super::limiter::{RateLimitDecision, VolatileRateLimiter};
use super::policy::RateLimitPolicy;
use super::{RateLimitFlow, RateLimitKey};

use crate::common::validation::validate_email;

// ── Helpers ────────────────────────────────────────────────────────────────

fn test_limiter() -> VolatileRateLimiter {
    VolatileRateLimiter::new(Box::new(TestDigest::new("login-tests")))
}

fn opaque_digest(label: &str) -> String {
    let provider = TestDigest::new("login-tests");
    provider.digest_normalized_email(label)
}

fn login_account_key(digest: &str) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::AccountDigest(digest.to_string()),
    ]))
}

fn ip_key(octet: u8) -> RateLimitKey {
    RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)))
}

fn account_policy() -> RateLimitPolicy {
    RateLimitPolicy::ten_per_sixty()
}

// ── Bucket independence ─────────────────────────────────────────────────────

#[test]
fn ip_and_account_buckets_are_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = ip_key(1);
    let account = login_account_key(&opaque_digest("identity-alpha"));

    // Fill IP budget
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Account bucket still has full capacity
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
}

#[test]
fn two_accounts_behind_one_ip_have_independent_buckets() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let alice = login_account_key(&opaque_digest("identity-one"));
    let bob = login_account_key(&opaque_digest("identity-two"));

    // Alice exhausts her bucket
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());

    // Bob's bucket is untouched
    assert!(limiter.check_and_increment(&bob, &policy, t0).is_allowed());
}

#[test]
fn one_account_from_multiple_ips_converges_on_single_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let account = login_account_key(&opaque_digest("identity-charlie"));

    // Two hits on the same account bucket (from any IP)
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
}

#[test]
fn flow_scoped_keys_prevent_cross_flow_collision() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();
    let digest = opaque_digest("identity-delta");

    let login_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::AccountDigest(digest.clone()),
    ]));
    let register_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Registration),
        RateLimitKey::AccountDigest(digest),
    ]));

    // Login bucket exhausted
    assert!(limiter
        .check_and_increment(&login_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&login_key, &policy, t0)
        .is_allowed());

    // Registration bucket unaffected
    assert!(limiter
        .check_and_increment(&register_key, &policy, t0)
        .is_allowed());
}

// ── Normalization & digest equivalence ──────────────────────────────────────
//
// These tests prove that the authoritative server-side `validate_email`
// (trim + lowercase) produces equivalent normalized outputs for equivalent
// identity inputs, and that the digest provider maps those normalized
// outputs to the same opaque digest.
//
// No literal email address appears in this file.  Test identity parts and
// the domain are decomposed into opaque constants; inputs and expected
// outputs are assembled via `format!`.

/// Opaque local-part labels — not real identifiers.
const ID_LOCAL_LOWER: &str = "test-alpha";
const ID_LOCAL_UPPER: &str = "TEST-ALPHA";
const ID_LOCAL_TITLE: &str = "Test-Alpha";
const ID_LOCAL_BRAVO: &str = "identity-bravo";
const ID_LOCAL_CHARLIE: &str = "identity-charlie";
/// Reserved test domain.
const DOM: &str = "code.test";

#[test]
fn equivalent_normalized_identities_map_to_same_digest() {
    // Given: equivalent identity strings differing only in casing and whitespace,
    //        assembled from opaque constants — no literal address in source.
    let input_a = format!("{ID_LOCAL_LOWER}@{DOM}");
    let input_b = format!("{ID_LOCAL_UPPER}@{DOM}");
    let input_c = format!("  {ID_LOCAL_TITLE}@{DOM}  ");
    let input_d = format!("{ID_LOCAL_TITLE}@{DOM}"); // same normalized form as c

    // When: each is normalized by the authoritative server-side validator
    let norm_a = validate_email(&input_a).expect("valid email");
    let norm_b = validate_email(&input_b).expect("valid email");
    let norm_c = validate_email(&input_c).expect("valid email");
    let norm_d = validate_email(&input_d).expect("valid email");

    // Then: all normalized forms are identical (trim + lowercase)
    let expected = format!("{ID_LOCAL_LOWER}@{DOM}");
    assert_eq!(norm_a, expected);
    assert_eq!(norm_b, expected);
    assert_eq!(norm_c, expected);
    assert_eq!(norm_d, expected);

    // Then: all produce the same opaque digest when fed to the provider
    let provider = TestDigest::new("login-tests");
    let d1 = provider.digest_normalized_email(&norm_a);
    let d2 = provider.digest_normalized_email(&norm_b);
    let d3 = provider.digest_normalized_email(&norm_c);
    let d4 = provider.digest_normalized_email(&norm_d);
    assert_eq!(d2, d1);
    assert_eq!(d3, d1);
    assert_eq!(d4, d1);

    // Then: the digest is opaque (hex-only, no raw identity)
    assert!(d1.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!d1.contains('@'));
    assert!(!d1.contains("alpha"));
}

#[test]
fn distinct_normalized_identities_produce_distinct_digests() {
    // Given: two distinct identity strings assembled from opaque constants
    let norm_a = validate_email(&format!("{ID_LOCAL_BRAVO}@{DOM}")).expect("valid email");
    let norm_b = validate_email(&format!("{ID_LOCAL_CHARLIE}@{DOM}")).expect("valid email");

    // When: digested through the provider
    let provider = TestDigest::new("login-tests");
    let da = provider.digest_normalized_email(&norm_a);
    let db = provider.digest_normalized_email(&norm_b);

    // Then: digests are different and opaque
    assert_ne!(da, db);
    assert!(!da.contains('@'));
    assert!(!db.contains('@'));
    assert!(da.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(db.chars().all(|c| c.is_ascii_hexdigit()));
}

// ── Account bucket exhaustion ───────────────────────────────────────────────

#[test]
fn account_bucket_exhaustion_returns_exhausted() {
    let limiter = test_limiter();
    let policy = account_policy(); // 10/60
    let t0 = Instant::now();
    let account = login_account_key(&opaque_digest("identity-hotel"));

    // All 10 allowed
    for _ in 0..10 {
        assert!(limiter
            .check_and_increment(&account, &policy, t0)
            .is_allowed());
    }
    // 11th exhausted
    assert!(matches!(
        limiter.check_and_increment(&account, &policy, t0),
        RateLimitDecision::Exhausted { .. }
    ));
}

#[test]
fn account_bucket_exhaustion_does_not_affect_ip() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(5, 60);
    let t0 = Instant::now();

    let account = login_account_key(&opaque_digest("identity-india"));
    let ip = ip_key(42);

    // Exhaust account bucket
    for _ in 0..5 {
        limiter.check_and_increment(&account, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());

    // IP bucket still has full capacity
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
}

// ── Clear on success ────────────────────────────────────────────────────────

#[test]
fn clear_key_resets_account_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let account = login_account_key(&opaque_digest("identity-juliett"));

    // Accumulate some failures
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());

    // Clear on success
    limiter.clear_key(&account);

    // Fresh capacity
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_key_only_affects_matching_account() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let alice = login_account_key(&opaque_digest("identity-kilo"));
    let bob = login_account_key(&opaque_digest("identity-lima"));

    // Both accumulate failures
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&bob, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&bob, &policy, t0).is_allowed());

    // Alice succeeds — clears only her bucket
    limiter.clear_key(&alice);

    // Alice: fresh
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());

    // Bob: still has 2 failures, 1 left
    assert!(limiter.check_and_increment(&bob, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&bob, &policy, t0).is_allowed());
}

#[test]
fn clear_key_does_not_affect_ip_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = ip_key(99);
    let account = login_account_key(&opaque_digest("identity-mike"));

    // Exhaust IP bucket
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Also track account
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());

    // Clear account (password success) — must NOT clear IP
    limiter.clear_key(&account);

    // IP still exhausted
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Account reset
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
}

// ── No raw email in keys or debug output ────────────────────────────────────

#[test]
fn account_key_debug_has_no_raw_email() {
    let digest = opaque_digest("identity-november");
    let key = login_account_key(&digest);
    let debugged = format!("{key:?}");
    let displayed = format!("{key}");

    assert!(!debugged.contains('@'), "raw email in debug: {debugged}");
    assert!(
        !displayed.contains('@'),
        "raw email in display: {displayed}"
    );
    assert!(
        !debugged.contains("identity-november"),
        "raw label in debug: {debugged}"
    );
}

#[test]
fn account_digest_is_hex_not_raw_email() {
    let digest = opaque_digest("identity-oscar");
    // Digest should be hex-only (no raw input)
    assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!digest.contains('@'));
}

// ── Window expiry ───────────────────────────────────────────────────────────

#[test]
fn account_bucket_resets_after_window_expiry() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 10);
    let t0 = Instant::now();
    let account = login_account_key(&opaque_digest("identity-papa"));

    // Exhaust
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());

    // Window expires
    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter
        .check_and_increment(&account, &policy, t1)
        .is_allowed());
}

#[test]
fn account_bucket_exhaustion_includes_retry_after() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 30);
    let t0 = Instant::now();
    let account = login_account_key(&opaque_digest("identity-quebec"));

    limiter.check_and_increment(&account, &policy, t0);
    let decision = limiter.check_and_increment(&account, &policy, t0);
    match decision {
        RateLimitDecision::Exhausted { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 30);
        }
        _ => panic!("expected Exhausted"),
    }
}

// ── Generic vs account equality ─────────────────────────────────────────────

#[test]
fn bare_account_digest_and_flow_scoped_differ() {
    let digest = opaque_digest("identity-romeo");
    let bare = RateLimitKey::AccountDigest(digest.clone());
    let scoped = login_account_key(&digest);
    assert_ne!(bare, scoped);
}

#[test]
fn ip_key_and_account_key_never_equal() {
    let ip = ip_key(1);
    let account = login_account_key(&opaque_digest("identity-sierra"));
    assert_ne!(ip, account);
}
