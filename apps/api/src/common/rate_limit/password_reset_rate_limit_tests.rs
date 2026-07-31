//! Focused tests for the password-reset identity-aware rate-limit pattern.
//!
//! These tests exercise the [`VolatileRateLimiter`] with flow-scoped IP keys
//! and two separate identity-key dimensions for verify/confirm:
//! (a) account dimension — AccountDigest (email-based, opaque), and
//! (b) user/token-challenge dimension — UserId (DB-resolved identity).
//! Every test is deterministic, DB-free, and uses only opaque UUID identity
//! components — never raw reset codes, tokens, emails, or passwords.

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
    VolatileRateLimiter::new(Box::new(TestDigest::new("pw-reset-tests")))
}

fn opaque_digest(label: &str) -> String {
    let provider = TestDigest::new("t");
    provider.digest_normalized_email(label)
}

fn user_id(label: u8) -> Uuid {
    Uuid::from_bytes([label; 16])
}

fn ip_key(addr: [u8; 4]) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::PasswordReset),
        RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::from(addr))),
    ]))
}

/// PasswordReset account dimension key (AccountDigest — email-based).
fn account_dimension_key(label: &str) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::PasswordReset),
        RateLimitKey::AccountDigest(opaque_digest(label)),
    ]))
}

/// PasswordReset user/token-challenge dimension key (UserId — DB-resolved).
fn user_dimension_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::PasswordReset),
        RateLimitKey::UserId(uid),
    ]))
}

fn identity_policy() -> RateLimitPolicy {
    RateLimitPolicy::ten_per_sixty()
}

// ── Key definitions ────────────────────────────────────────────────────────

#[test]
fn password_reset_flow_key_displays_correctly() {
    let key = RateLimitKey::Flow(RateLimitFlow::PasswordReset);
    assert_eq!(format!("{key}"), "flow:password_reset");
}

#[test]
fn password_reset_flow_key_debug_shows_name() {
    let key = RateLimitKey::Flow(RateLimitFlow::PasswordReset);
    let debug = format!("{key:?}");
    assert_eq!(debug, "Flow(password_reset)");
}

#[test]
fn ip_and_user_dimension_keys_are_independent() {
    let ip = ip_key([10, 0, 0, 1]);
    let id = user_dimension_key(user_id(1));
    assert_ne!(ip, id);
}

#[test]
fn user_dimension_keys_for_different_users_are_independent() {
    let u1 = user_dimension_key(user_id(1));
    let u2 = user_dimension_key(user_id(2));
    assert_ne!(u1, u2);
}

#[test]
fn ip_keys_for_different_addresses_are_independent() {
    let ip1 = ip_key([10, 0, 0, 1]);
    let ip2 = ip_key([10, 0, 0, 2]);
    assert_ne!(ip1, ip2);
}

#[test]
fn account_dimension_keys_for_different_labels_are_independent() {
    let k1 = account_dimension_key("identity-one");
    let k2 = account_dimension_key("identity-two");
    assert_ne!(k1, k2);
}

// ── IP bucket independence ─────────────────────────────────────────────────

#[test]
fn ip_bucket_allows_up_to_burst() {
    let limiter = test_limiter();
    let policy = identity_policy(); // 10/60
    let t0 = Instant::now();
    let key = ip_key([10, 0, 0, 1]);

    for _ in 0..10 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());
}

#[test]
fn ip_bucket_exhausted_returns_retry_after() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = ip_key([10, 0, 0, 1]);

    for _ in 0..10 {
        limiter.check_and_increment(&key, &policy, t0);
    }
    let decision = limiter.check_and_increment(&key, &policy, t0);
    match decision {
        RateLimitDecision::Exhausted { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 60);
        }
        _ => panic!("expected Exhausted, got {decision:?}"),
    }
}

#[test]
fn ip_bucket_resets_after_window_expiry() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 10);
    let t0 = Instant::now();
    let key = ip_key([10, 0, 0, 2]);

    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter.check_and_increment(&key, &policy, t1).is_allowed());
}

#[test]
fn different_ip_keys_are_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip1 = ip_key([1, 1, 1, 1]);
    let ip2 = ip_key([2, 2, 2, 2]);

    assert!(limiter.check_and_increment(&ip1, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip1, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip1, &policy, t0).is_allowed());

    assert!(limiter.check_and_increment(&ip2, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip2, &policy, t0).is_allowed());
}

#[test]
fn ip_and_identity_buckets_are_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = ip_key([10, 0, 0, 1]);
    let id = user_dimension_key(user_id(1));

    // Exhaust IP
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());

    // Identity bucket unaffected
    assert!(limiter.check_and_increment(&id, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&id, &policy, t0).is_allowed());
}

// ── Identity bucket independence ───────────────────────────────────────────

#[test]
fn identity_bucket_allows_up_to_burst() {
    let limiter = test_limiter();
    let policy = identity_policy(); // 10/60
    let t0 = Instant::now();
    let key = user_dimension_key(user_id(1));

    for _ in 0..10 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());
}

#[test]
fn identity_bucket_exhausted_returns_retry_after() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = user_dimension_key(user_id(1));

    for _ in 0..10 {
        limiter.check_and_increment(&key, &policy, t0);
    }
    let decision = limiter.check_and_increment(&key, &policy, t0);
    match decision {
        RateLimitDecision::Exhausted { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 60);
        }
        _ => panic!("expected Exhausted, got {decision:?}"),
    }
}

#[test]
fn identity_bucket_resets_after_window_expiry() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 10);
    let t0 = Instant::now();
    let key = user_dimension_key(user_id(2));

    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter.check_and_increment(&key, &policy, t1).is_allowed());
}

#[test]
fn two_users_have_independent_identity_buckets() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let alice = user_dimension_key(user_id(1));
    let bob = user_dimension_key(user_id(2));

    // Alice exhausts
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

    // Bob's bucket untouched
    assert!(limiter.check_and_increment(&bob, &policy, t0).is_allowed());
}

// ── Clear on success: identity only, IP untouched ──────────────────────────

#[test]
fn clear_user_dimension_key_resets_counter() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let key = user_dimension_key(user_id(1));

    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());

    limiter.clear_key(&key);

    // Fresh capacity
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
}

#[test]
fn clear_user_dimension_key_does_not_affect_other_user_dimension_key() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    let alice = user_dimension_key(user_id(1));
    let bob = user_dimension_key(user_id(2));

    // Both accumulate
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&bob, &policy, t0).is_allowed());
    assert!(!limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    assert!(!limiter.check_and_increment(&bob, &policy, t0).is_allowed());

    // Clear Alice only
    limiter.clear_key(&alice);

    // Alice reset
    assert!(limiter
        .check_and_increment(&alice, &policy, t0)
        .is_allowed());
    // Bob still exhausted
    assert!(!limiter.check_and_increment(&bob, &policy, t0).is_allowed());
}

#[test]
fn clear_user_dimension_key_does_not_affect_ip_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = ip_key([10, 0, 0, 1]);
    let id = user_dimension_key(user_id(1));

    // Exhaust both
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&id, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&id, &policy, t0).is_allowed());

    // Clear identity on success
    limiter.clear_key(&id);

    // IP still exhausted
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    // Identity reset
    assert!(limiter.check_and_increment(&id, &policy, t0).is_allowed());
}

#[test]
fn ip_bucket_never_cleared_by_identity_success() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let ip = ip_key([10, 0, 0, 3]);
    let id = user_dimension_key(user_id(1));

    // Accumulate both
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&id, &policy, t0).is_allowed());

    // Clear identity key (simulating successful proof)
    limiter.clear_key(&id);

    // Identity should have fresh capacity
    assert!(limiter.check_and_increment(&id, &policy, t0).is_allowed());

    // IP should NOT be replenished — still has 1 remaining from burst=3
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());
}

// ── Two-dimension architecture: account + user keys ──────────────────────────

#[test]
fn account_and_user_dimension_keys_are_different_types() {
    let uid = user_id(1);
    let account = account_dimension_key("identity-alpha");
    let user = user_dimension_key(uid);
    assert_ne!(account, user);
}

#[test]
fn account_and_user_dimensions_are_independent_buckets() {
    // Same user/account but different key types — exhausting one dimension
    // must not affect the other.
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let account = account_dimension_key("identity-bravo");
    let user = user_dimension_key(user_id(1));

    // Exhaust account dimension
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

    // User dimension bucket unaffected
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
}

#[test]
fn dual_clear_on_success_clears_both_account_and_user_keys() {
    // Successful proof clears both identity dimensions.
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let account = account_dimension_key("identity-charlie");
    let user = user_dimension_key(user_id(1));

    // Accumulate failures on both dimensions
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());

    // Clear both (simulating successful verification/confirmation)
    limiter.clear_key(&account);
    limiter.clear_key(&user);

    // Both dimensions should have fresh capacity
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
}

#[test]
fn clear_account_key_does_not_affect_user_key() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    let account = account_dimension_key("identity-delta");
    let user = user_dimension_key(user_id(1));

    // Both dimensions exhausted
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
    assert!(!limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(!limiter.check_and_increment(&user, &policy, t0).is_allowed());

    // Clear only account dimension
    limiter.clear_key(&account);

    // Account: fresh
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    // User: still exhausted
    assert!(!limiter.check_and_increment(&user, &policy, t0).is_allowed());
}

#[test]
fn clear_user_key_does_not_affect_account_key() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    let account = account_dimension_key("identity-echo");
    let user = user_dimension_key(user_id(1));

    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
    assert!(!limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(!limiter.check_and_increment(&user, &policy, t0).is_allowed());

    limiter.clear_key(&user);

    // User: fresh
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
    // Account: still exhausted
    assert!(!limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
}

#[test]
fn dual_clear_does_not_affect_ip_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip = ip_key([10, 0, 0, 1]);
    let account = account_dimension_key("identity-foxtrot");
    let user = user_dimension_key(user_id(1));

    // Exhaust all three
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());

    // Clear both identity keys (simulating successful proof)
    limiter.clear_key(&account);
    limiter.clear_key(&user);

    // IP still exhausted
    assert!(!limiter.check_and_increment(&ip, &policy, t0).is_allowed());
    // Both identity dimensions reset
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
}

#[test]
fn account_dimension_exhaustion_independent_of_user_dimension() {
    // Same user, different dimensions — account exhaustion doesn't spill into user.
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();
    let uid = user_id(1);

    let account = account_dimension_key("identity-golf");
    let user = user_dimension_key(uid);

    // Exhaust account dimension
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&account, &policy, t0)
        .is_allowed());

    // User dimension still has full budget
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
    assert!(limiter.check_and_increment(&user, &policy, t0).is_allowed());
    assert!(!limiter.check_and_increment(&user, &policy, t0).is_allowed());
}

// ── Request account signal: wired Disabled, no behavior change ──────────────

#[test]
fn account_dimension_disabled_policy_always_allows() {
    // Request account signal is wired with Disabled policy. It never blocks
    // and produces zero entries (no-op confirmed).
    let limiter = test_limiter();
    let policy = RateLimitPolicy::disabled();
    let t0 = Instant::now();
    let key = account_dimension_key("identity-hotel");

    for _ in 0..100 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    assert_eq!(limiter.entry_count(), 0);
}

// ── Flow-scoped collision prevention ───────────────────────────────────────

#[test]
fn password_reset_flow_prevents_collision_with_login() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    // PasswordReset + UserId
    let pw_reset_key = user_dimension_key(user_id(1));
    // Login + UserId (hypothetical)
    let login_user_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::UserId(user_id(1)),
    ]));

    assert!(limiter
        .check_and_increment(&pw_reset_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_reset_key, &policy, t0)
        .is_allowed());

    // Login bucket unaffected
    assert!(limiter
        .check_and_increment(&login_user_key, &policy, t0)
        .is_allowed());
}

#[test]
fn password_reset_flow_prevents_collision_with_password_change() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    let pw_reset_key = user_dimension_key(user_id(1));
    let pw_change_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::PasswordChange),
        RateLimitKey::UserId(user_id(1)),
    ]));

    assert!(limiter
        .check_and_increment(&pw_reset_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_reset_key, &policy, t0)
        .is_allowed());

    // Password-change bucket unaffected
    assert!(limiter
        .check_and_increment(&pw_change_key, &policy, t0)
        .is_allowed());
}

// ── No raw secrets in keys ─────────────────────────────────────────────────

#[test]
fn ip_key_debug_has_no_secrets() {
    let key = ip_key([10, 0, 0, 1]);
    let debugged = format!("{key:?}");
    let displayed = format!("{key}");

    assert!(!debugged.contains("password"));
    assert!(!debugged.contains("secret"));
    assert!(!displayed.contains("secret"));
    assert!(displayed.contains("flow:password_reset"));
}

#[test]
fn user_dimension_key_debug_has_no_secrets() {
    let key = user_dimension_key(user_id(1));
    let debugged = format!("{key:?}");
    let displayed = format!("{key}");

    // Must not contain credential/code material
    assert!(!debugged.contains("code"));
    assert!(!debugged.contains("token"));
    assert!(!debugged.contains("password"));
    assert!(!debugged.contains("email"));
    // Must contain user UUID (opaque)
    assert!(displayed.contains("user:"));
    assert!(displayed.contains("flow:password_reset"));
}

#[test]
fn account_dimension_key_debug_redacts_digest() {
    let key = account_dimension_key("identity-quebec");
    let debugged = format!("{key:?}");

    // Must not contain raw label text
    assert!(!debugged.contains("quebec"));
    // Composite debug shows count, not contents
    assert!(debugged.contains("Composite"));
}

#[test]
fn account_dimension_key_display_shows_only_flow_and_prefix() {
    let key = account_dimension_key("identity-romeo");
    let displayed = format!("{key}");

    // Display shows flow + 8-char account prefix, never raw email
    assert!(displayed.contains("flow:password_reset"));
    assert!(displayed.contains("account:"));
    assert!(!displayed.contains("romeo"));
    assert!(!displayed.contains("@"));
}

#[test]
fn user_dimension_key_display_is_opaque() {
    let key = user_dimension_key(user_id(1));
    let displayed = format!("{key}");

    assert!(displayed.contains("user:"));
    assert!(displayed.contains("flow:password_reset"));
    // Must not contain credential material — flow namespace is fine.
    assert!(!displayed.contains("email"));
    assert!(!displayed.contains("code"));
    assert!(!displayed.contains("token"));
}
