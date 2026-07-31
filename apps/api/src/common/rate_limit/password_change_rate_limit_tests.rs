//! Focused tests for the password-change credential-proof rate-limit pattern.
//!
//! These tests exercise the [`VolatileRateLimiter`] with user-scoped keys
//! for (a) wrong-current-password and (b) invalid TOTP/recovery-code proof,
//! using the `10/60` policy. Every test is deterministic, DB-free, and uses
//! only opaque UUID identity components — never raw passwords, tokens, or
//! credential text.

use std::time::{Duration, Instant};

use uuid::Uuid;

use super::key::MfaOperation;
use super::limiter::{RateLimitDecision, VolatileRateLimiter};
use super::policy::RateLimitPolicy;
use super::{RateLimitFlow, RateLimitKey};

use crate::common::rate_limit::digest::TestDigest;

// ── Helpers ────────────────────────────────────────────────────────────────

fn test_limiter() -> VolatileRateLimiter {
    VolatileRateLimiter::new(Box::new(TestDigest::new("pw-change-tests")))
}

fn user_id(label: u8) -> Uuid {
    Uuid::from_bytes([label; 16])
}

/// Current-password failure key: PasswordChange flow, per-user.
fn password_failure_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::PasswordChange),
        RateLimitKey::UserId(uid),
    ]))
}

/// MFA failure key (invalid TOTP proof): Mfa flow, per-user, Totp operation.
/// Matches the production `totp_failure_key` in service.rs's `change_password()`.
fn mfa_failure_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::Totp),
    ]))
}

fn identity_policy() -> RateLimitPolicy {
    RateLimitPolicy::ten_per_sixty()
}

// ── Key definitions ────────────────────────────────────────────────────────

#[test]
fn password_change_flow_key_displays_correctly() {
    let key = RateLimitKey::Flow(RateLimitFlow::PasswordChange);
    assert_eq!(format!("{key}"), "flow:password_change");
}

#[test]
fn password_change_flow_key_debug_shows_name() {
    let key = RateLimitKey::Flow(RateLimitFlow::PasswordChange);
    let debug = format!("{key:?}");
    assert_eq!(debug, "Flow(password_change)");
}

#[test]
fn password_and_mfa_keys_are_independent() {
    let uid = user_id(1);
    let pw_key = password_failure_key(uid);
    let mfa_key = mfa_failure_key(uid);

    // Same user, different key categories → not equal.
    assert_ne!(pw_key, mfa_key);
}

#[test]
fn password_keys_for_different_users_are_independent() {
    let u1 = password_failure_key(user_id(1));
    let u2 = password_failure_key(user_id(2));
    assert_ne!(u1, u2);
}

#[test]
fn mfa_keys_for_different_users_are_independent() {
    let u1 = mfa_failure_key(user_id(1));
    let u2 = mfa_failure_key(user_id(2));
    assert_ne!(u1, u2);
}

#[test]
fn password_change_totp_differs_from_confirm_and_regenerate() {
    let uid = user_id(1);
    let pw_totp = mfa_failure_key(uid);
    let confirm = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::TotpConfirm),
    ]));
    let regen = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::TotpRegenerate),
    ]));

    // Same user, same Mfa flow — only the MfaOperation discriminator differs.
    assert_ne!(
        pw_totp, confirm,
        "password-change Totp must differ from TotpConfirm"
    );
    assert_ne!(
        pw_totp, regen,
        "password-change Totp must differ from TotpRegenerate"
    );
    assert_ne!(
        confirm, regen,
        "TotpConfirm must differ from TotpRegenerate"
    );
}

// ── Bucket independence ────────────────────────────────────────────────────

#[test]
fn password_and_mfa_buckets_are_independent() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();
    let uid = user_id(1);

    let pw_key = password_failure_key(uid);
    let mfa_key = mfa_failure_key(uid);

    // Exhaust password bucket
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());

    // MFA bucket unaffected
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
}

#[test]
fn two_users_have_independent_password_buckets() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();

    let alice = password_failure_key(user_id(1));
    let bob = password_failure_key(user_id(2));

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
fn two_sessions_same_user_share_password_bucket() {
    // Password failures are keyed by UserId only — two sessions
    // for the same user converge on the same bucket.
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let uid = user_id(1);

    // Both "sessions" for the same user use the same key
    let pw_key = password_failure_key(uid);

    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
}

// ── Exhaustion returns Exhausted ───────────────────────────────────────────

#[test]
fn password_bucket_exhaustion_returns_exhausted_with_retry_after() {
    let limiter = test_limiter();
    let policy = identity_policy(); // 10/60
    let t0 = Instant::now();
    let pw_key = password_failure_key(user_id(1));

    for _ in 0..10 {
        assert!(limiter
            .check_and_increment(&pw_key, &policy, t0)
            .is_allowed());
    }
    let decision = limiter.check_and_increment(&pw_key, &policy, t0);
    match decision {
        RateLimitDecision::Exhausted { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 60);
        }
        _ => panic!("expected Exhausted, got {decision:?}"),
    }
}

#[test]
fn mfa_bucket_exhaustion_returns_exhausted_with_retry_after() {
    let limiter = test_limiter();
    let policy = identity_policy(); // 10/60
    let t0 = Instant::now();
    let mfa_key = mfa_failure_key(user_id(1));

    for _ in 0..10 {
        assert!(limiter
            .check_and_increment(&mfa_key, &policy, t0)
            .is_allowed());
    }
    let decision = limiter.check_and_increment(&mfa_key, &policy, t0);
    match decision {
        RateLimitDecision::Exhausted { retry_after_secs } => {
            assert!(retry_after_secs > 0);
            assert!(retry_after_secs <= 60);
        }
        _ => panic!("expected Exhausted, got {decision:?}"),
    }
}

// ── Clear on success ──────────────────────────────────────────────────────

#[test]
fn clear_key_resets_password_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let pw_key = password_failure_key(user_id(1));

    // Accumulate failures
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());

    // Clear on success
    limiter.clear_key(&pw_key);

    // Fresh capacity
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_key_resets_mfa_bucket() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 60);
    let t0 = Instant::now();
    let mfa_key = mfa_failure_key(user_id(1));

    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());

    limiter.clear_key(&mfa_key);

    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_password_key_does_not_affect_mfa_key() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();
    let uid = user_id(1);

    let pw_key = password_failure_key(uid);
    let mfa_key = mfa_failure_key(uid);

    // Both accumulate failures
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    // Both exhausted (burst=1 → 2nd hit is exhausted)
    assert!(!limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());

    // Clear only password bucket
    limiter.clear_key(&pw_key);

    // Password: fresh (1st hit allowed)
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    // 2nd hit exhausted again
    assert!(!limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());

    // MFA: still exhausted
    assert!(!limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_password_key_does_not_affect_ip_bucket() {
    use std::net::{IpAddr, Ipv4Addr};

    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip_key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let pw_key = password_failure_key(user_id(1));

    // Exhaust IP bucket
    assert!(limiter
        .check_and_increment(&ip_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&ip_key, &policy, t0)
        .is_allowed());

    // Track password failure
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());

    // Clear password bucket on success — must NOT clear IP
    limiter.clear_key(&pw_key);

    // IP still exhausted
    assert!(!limiter
        .check_and_increment(&ip_key, &policy, t0)
        .is_allowed());

    // Password reset
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_mfa_key_does_not_affect_ip_bucket() {
    use std::net::{IpAddr, Ipv4Addr};

    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(2, 60);
    let t0 = Instant::now();

    let ip_key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let mfa_key = mfa_failure_key(user_id(1));

    assert!(limiter
        .check_and_increment(&ip_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&ip_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());

    limiter.clear_key(&mfa_key);

    // IP still exhausted
    assert!(!limiter
        .check_and_increment(&ip_key, &policy, t0)
        .is_allowed());
    // MFA reset
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
}

// ── Window expiry ──────────────────────────────────────────────────────────

#[test]
fn password_bucket_resets_after_window_expiry() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 10);
    let t0 = Instant::now();
    let pw_key = password_failure_key(user_id(1));

    // Exhaust
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());

    // Window expires
    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t1)
        .is_allowed());
}

#[test]
fn mfa_bucket_resets_after_window_expiry() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(3, 10);
    let t0 = Instant::now();
    let mfa_key = mfa_failure_key(user_id(1));

    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());

    let t1 = t0 + Duration::from_secs(11);
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t1)
        .is_allowed());
}

// ── No raw secrets in keys ─────────────────────────────────────────────────

#[test]
fn password_key_debug_has_no_secrets() {
    let key = password_failure_key(user_id(1));
    let debugged = format!("{key:?}");
    let displayed = format!("{key}");

    // Must not contain raw credential material (the flow name
    // "password_change" is acceptable — it's a namespace, not a secret).
    assert!(!debugged.contains("secret"));
    assert!(!displayed.contains("secret"));
    // Must contain user UUID (opaque)
    assert!(displayed.contains("user:"));
}

#[test]
fn mfa_key_debug_has_no_secrets() {
    let key = mfa_failure_key(user_id(1));
    let debugged = format!("{key:?}");
    let displayed = format!("{key}");

    assert!(!debugged.contains("totp"));
    assert!(!debugged.contains("recovery"));
    assert!(!debugged.contains("code"));
    // Must contain user UUID and MFA flow
    assert!(displayed.contains("user:"));
    assert!(displayed.contains("flow:mfa"));
}

// ── Disabled policy always allows ──────────────────────────────────────────

#[test]
fn disabled_policy_always_allows_password_key() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::disabled();
    let t0 = Instant::now();
    let pw_key = password_failure_key(user_id(1));

    for _ in 0..100 {
        assert!(limiter
            .check_and_increment(&pw_key, &policy, t0)
            .is_allowed());
    }
    assert_eq!(limiter.entry_count(), 0);
}

#[test]
fn disabled_policy_always_allows_mfa_key() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::disabled();
    let t0 = Instant::now();
    let mfa_key = mfa_failure_key(user_id(1));

    for _ in 0..100 {
        assert!(limiter
            .check_and_increment(&mfa_key, &policy, t0)
            .is_allowed());
    }
    assert_eq!(limiter.entry_count(), 0);
}

// ── Flow-scoped collision prevention ───────────────────────────────────────

#[test]
fn password_change_flow_prevents_collision_with_login() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();

    // PasswordChange + UserId
    let pw_key = password_failure_key(user_id(1));
    // Login + UserId (hypothetical — not used today, but proves scoping)
    let login_user_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::UserId(user_id(1)),
    ]));

    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());

    // Login bucket unaffected
    assert!(limiter
        .check_and_increment(&login_user_key, &policy, t0)
        .is_allowed());
}

#[test]
fn mfa_flow_prevents_collision_with_password_change_flow() {
    let limiter = test_limiter();
    let policy = RateLimitPolicy::fixed(1, 60);
    let t0 = Instant::now();
    let uid = user_id(1);

    let pw_key = password_failure_key(uid);
    let mfa_key = mfa_failure_key(uid);

    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&mfa_key, &policy, t0)
        .is_allowed());
}
