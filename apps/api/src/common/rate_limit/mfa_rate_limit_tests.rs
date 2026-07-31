//! Focused tests for the MFA operation rate-limit pattern.
//!
//! These tests exercise the [`VolatileRateLimiter`] with identity-scoped
//! keys for the five MFA hooks: TOTP enrollment confirm, 2FA-disable
//! TOTP-or-recovery (combined bucket), 2FA-disable password,
//! recovery-code regeneration, and password-change TOTP step-up.
//! Every test is deterministic, DB-free, and uses only opaque UUID
//! identity components — never raw codes, passwords, or secrets.

use std::time::{Duration, Instant};

use uuid::Uuid;

use super::key::MfaOperation;
use super::limiter::{RateLimitDecision, VolatileRateLimiter};
use super::policy::RateLimitPolicy;
use super::{RateLimitFlow, RateLimitKey};

use crate::common::rate_limit::digest::TestDigest;

// ── Helpers ────────────────────────────────────────────────────────────────

fn test_limiter() -> VolatileRateLimiter {
    VolatileRateLimiter::new(Box::new(TestDigest::new("mfa-tests")))
}

fn user_id(label: u8) -> Uuid {
    Uuid::from_bytes([label; 16])
}

fn identity_policy() -> RateLimitPolicy {
    RateLimitPolicy::five_per_sixty()
}

/// TOTP confirm failure key: Mfa flow, per-user, TOTP-confirm operation.
fn confirm_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::TotpConfirm),
    ]))
}

/// 2FA-disable combined TOTP-or-recovery proof key: Mfa flow, per-user,
/// Recovery operation (combined gate, not proof-method detection).
fn disable_combined_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::Recovery),
    ]))
}

/// 2FA-disable password proof key: Mfa flow, per-user, Password operation.
fn disable_password_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::Password),
    ]))
}

/// Recovery-code regeneration TOTP key: Mfa flow, per-user, TotpRegenerate operation.
fn regen_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::TotpRegenerate),
    ]))
}

/// Password-change TOTP step-up key: Mfa flow, per-user, bare Totp operation.
fn totp_change_password_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::Totp),
    ]))
}

/// Challenge-attempt volatile bucket key: Mfa flow, per-user, ChallengeAttempt
/// operation.  Converges failed attempts across different challenge IDs for the
/// same user; does NOT include a per-challenge dimension.
fn challenge_attempt_key(uid: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(uid),
        RateLimitKey::MfaOperation(MfaOperation::ChallengeAttempt),
    ]))
}

// ── TOTP confirm (enrollment) ──────────────────────────────────────────────

#[test]
fn confirm_totp_five_per_sixty_allows_5_rejects_6th() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = confirm_key(user_id(1));

    for _ in 0..5 {
        assert_eq!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Allowed,
            "attempts 1–5 must be allowed"
        );
    }

    let decision = limiter.check_and_increment(&key, &policy, t0);
    assert!(
        matches!(decision, RateLimitDecision::Exhausted { .. }),
        "6th attempt must be exhausted, got {decision:?}"
    );
}

#[test]
fn confirm_totp_success_clears_bucket_and_resets_counter() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = confirm_key(user_id(2));

    // Exhaust the bucket.
    for _ in 0..5 {
        limiter.check_and_increment(&key, &policy, t0);
    }
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

    // Clear on success (simulates the success path calling clear_key).
    limiter.clear_key(&key);

    // After clear, the bucket is fresh.
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
}

// ── 2FA-disable combined proof (TOTP-or-recovery) ─────────────────────────

#[test]
fn disable_combined_proof_five_per_sixty_allows_5_rejects_6th() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = disable_combined_key(user_id(3));

    for _ in 0..5 {
        assert_eq!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Allowed,
            "attempts 1–5 must be allowed"
        );
    }

    let decision = limiter.check_and_increment(&key, &policy, t0);
    assert!(
        matches!(decision, RateLimitDecision::Exhausted { .. }),
        "6th attempt must be exhausted, got {decision:?}"
    );
}

#[test]
fn combined_proof_bucket_accumulates_both_failure_types() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    // Same identity — both invalid TOTP and invalid recovery code land on the
    // same combined bucket (MfaOperation::Recovery).
    let key = disable_combined_key(user_id(4));

    // 3 hits simulating wrong TOTP.
    for _ in 0..3 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    // 2 hits simulating wrong recovery code — same bucket.
    for _ in 0..2 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    // 6th hit exhausts the combined bucket.
    let decision = limiter.check_and_increment(&key, &policy, t0);
    assert!(matches!(decision, RateLimitDecision::Exhausted { .. }));
}

// ── 2FA-disable password ───────────────────────────────────────────────────

#[test]
fn disable_password_five_per_sixty_allows_5_rejects_6th() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = disable_password_key(user_id(5));

    for _ in 0..5 {
        assert_eq!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Allowed,
            "attempts 1–5 must be allowed"
        );
    }

    let decision = limiter.check_and_increment(&key, &policy, t0);
    assert!(
        matches!(decision, RateLimitDecision::Exhausted { .. }),
        "6th attempt must be exhausted, got {decision:?}"
    );
}

#[test]
fn password_bucket_independent_from_combined_proof_bucket() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(6);

    let combined = disable_combined_key(uid);
    let password = disable_password_key(uid);

    // Exhaust combined, password still fresh.
    for _ in 0..5 {
        limiter.check_and_increment(&combined, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&combined, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&password, &policy, t0)
        .is_allowed());

    // Exhaust password independently.
    for _ in 1..5 {
        limiter.check_and_increment(&password, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&password, &policy, t0)
        .is_allowed());
}

#[test]
fn disable_success_clears_both_buckets() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(7);

    let combined = disable_combined_key(uid);
    let password = disable_password_key(uid);

    // Exhaust both.
    for _ in 0..5 {
        limiter.check_and_increment(&combined, &policy, t0);
        limiter.check_and_increment(&password, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&combined, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&password, &policy, t0)
        .is_allowed());

    // Clear both (simulates the success path).
    limiter.clear_key(&combined);
    limiter.clear_key(&password);

    // Both fresh.
    assert!(limiter
        .check_and_increment(&combined, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&password, &policy, t0)
        .is_allowed());
}

// ── Recovery-code regeneration TOTP ────────────────────────────────────────

#[test]
fn regenerate_totp_five_per_sixty_allows_5_rejects_6th() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = regen_key(user_id(8));

    for _ in 0..5 {
        assert_eq!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Allowed,
            "attempts 1–5 must be allowed"
        );
    }

    let decision = limiter.check_and_increment(&key, &policy, t0);
    assert!(
        matches!(decision, RateLimitDecision::Exhausted { .. }),
        "6th attempt must be exhausted, got {decision:?}"
    );
}

#[test]
fn regenerate_success_clears_bucket_and_resets() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = regen_key(user_id(9));

    // Exhaust.
    for _ in 0..5 {
        limiter.check_and_increment(&key, &policy, t0);
    }
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

    // Clear on success.
    limiter.clear_key(&key);

    // Fresh after clear.
    assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
}

// ── Cross-operation bucket independence ────────────────────────────────────

#[test]
fn buckets_independent_across_operations() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();

    let uid_confirm = user_id(10);
    let uid_disable = user_id(11);
    let uid_regen = user_id(12);

    let c_key = confirm_key(uid_confirm);
    let dc_key = disable_combined_key(uid_disable);
    let dp_key = disable_password_key(uid_disable);
    let r_key = regen_key(uid_regen);

    // Exhaust confirm.
    for _ in 0..5 {
        limiter.check_and_increment(&c_key, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&c_key, &policy, t0)
        .is_allowed());

    // Disable buckets and regen bucket still fresh.
    assert!(limiter
        .check_and_increment(&dc_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&dp_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&r_key, &policy, t0)
        .is_allowed());
}

#[test]
fn same_user_different_operations_independent_keys() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(13);

    let c_key = confirm_key(uid);
    let dc_key = disable_combined_key(uid);
    let dp_key = disable_password_key(uid);
    let r_key = regen_key(uid);
    let pw_key = totp_change_password_key(uid);

    // All five operation keys are pairwise distinct for the same user.
    assert_ne!(
        c_key, r_key,
        "confirm and regen must be distinct Totp variants"
    );
    assert_ne!(c_key, pw_key);
    assert_ne!(r_key, pw_key);
    assert_ne!(c_key, dc_key);
    assert_ne!(c_key, dp_key);
    assert_ne!(r_key, dc_key);
    assert_ne!(r_key, dp_key);
    assert_ne!(pw_key, dc_key);
    assert_ne!(pw_key, dp_key);
    assert_ne!(dc_key, dp_key);

    // Exhaust confirm bucket.
    for _ in 0..5 {
        limiter.check_and_increment(&c_key, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&c_key, &policy, t0)
        .is_allowed());
    // Other buckets still fresh.
    assert!(limiter
        .check_and_increment(&r_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&dc_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&dp_key, &policy, t0)
        .is_allowed());

    // Exhaust regen bucket.
    for _ in 0..5 {
        limiter.check_and_increment(&r_key, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&r_key, &policy, t0)
        .is_allowed());
    // pw_change and disable buckets still fresh.
    assert!(limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&dc_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&dp_key, &policy, t0)
        .is_allowed());

    // Exhaust pw_change bucket.
    for _ in 0..5 {
        limiter.check_and_increment(&pw_key, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&pw_key, &policy, t0)
        .is_allowed());
    // Disable buckets still fresh (never touched).
    assert!(limiter
        .check_and_increment(&dc_key, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&dp_key, &policy, t0)
        .is_allowed());
}

// ── Three-way Totp-variant bucket isolation ───────────────────────────────

#[test]
fn three_totp_variants_have_independent_buckets() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(15);

    let confirm = confirm_key(uid);
    let regen = regen_key(uid);
    let pw_change = totp_change_password_key(uid);

    // Exhaust confirm → only confirm affected.
    for _ in 0..5 {
        limiter.check_and_increment(&confirm, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&confirm, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&regen, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&pw_change, &policy, t0)
        .is_allowed());

    // Exhaust regen → only regen affected (confirm stays exhausted from above).
    for _ in 0..5 {
        limiter.check_and_increment(&regen, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&regen, &policy, t0)
        .is_allowed());
    // pw_change still fresh.
    assert!(limiter
        .check_and_increment(&pw_change, &policy, t0)
        .is_allowed());

    // Exhaust pw_change → all three exhausted.
    for _ in 0..5 {
        limiter.check_and_increment(&pw_change, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&pw_change, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_confirm_only_clears_confirm_bucket() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(16);

    let confirm = confirm_key(uid);
    let regen = regen_key(uid);
    let pw_change = totp_change_password_key(uid);

    // Exhaust all three.
    for _ in 0..5 {
        limiter.check_and_increment(&confirm, &policy, t0);
        limiter.check_and_increment(&regen, &policy, t0);
        limiter.check_and_increment(&pw_change, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&confirm, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&regen, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_change, &policy, t0)
        .is_allowed());

    // Clear only confirm.
    limiter.clear_key(&confirm);

    // Confirm is fresh, regen and pw_change still exhausted.
    assert!(limiter
        .check_and_increment(&confirm, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&regen, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_change, &policy, t0)
        .is_allowed());
}

#[test]
fn clear_regen_only_clears_regen_bucket() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(17);

    let confirm = confirm_key(uid);
    let regen = regen_key(uid);
    let pw_change = totp_change_password_key(uid);

    // Exhaust all three.
    for _ in 0..5 {
        limiter.check_and_increment(&confirm, &policy, t0);
        limiter.check_and_increment(&regen, &policy, t0);
        limiter.check_and_increment(&pw_change, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&confirm, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&regen, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_change, &policy, t0)
        .is_allowed());

    // Clear only regen.
    limiter.clear_key(&regen);

    // Regen is fresh, confirm and pw_change still exhausted.
    assert!(!limiter
        .check_and_increment(&confirm, &policy, t0)
        .is_allowed());
    assert!(limiter
        .check_and_increment(&regen, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&pw_change, &policy, t0)
        .is_allowed());
}

#[test]
fn exhaust_regen_leaves_confirm_and_password_change_fresh() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(18);

    let regen = regen_key(uid);
    let confirm = confirm_key(uid);
    let pw_change = totp_change_password_key(uid);

    // Exhaust TotpRegenerate bucket only — never touch confirm or pw_change.
    for _ in 0..5 {
        assert!(
            limiter
                .check_and_increment(&regen, &policy, t0)
                .is_allowed(),
            "regen attempts 1–5 must be allowed"
        );
    }
    assert!(
        !limiter
            .check_and_increment(&regen, &policy, t0)
            .is_allowed(),
        "6th regen attempt must be exhausted"
    );

    // TotpConfirm and password-change Totp are completely untouched.
    assert!(
        limiter
            .check_and_increment(&confirm, &policy, t0)
            .is_allowed(),
        "confirm must still be fresh after regen exhaustion"
    );
    assert!(
        limiter
            .check_and_increment(&pw_change, &policy, t0)
            .is_allowed(),
        "password-change Totp must still be fresh after regen exhaustion"
    );
}

// ── Challenge-attempt volatile cross-challenge bucket ───────────────────────

#[test]
fn challenge_attempt_bucket_5_per_60_allows_5_rejects_6th() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = challenge_attempt_key(user_id(19));

    for _ in 0..5 {
        assert_eq!(
            limiter.check_and_increment(&key, &policy, t0),
            RateLimitDecision::Allowed,
            "attempts 1–5 must be allowed"
        );
    }

    let decision = limiter.check_and_increment(&key, &policy, t0);
    assert!(
        matches!(decision, RateLimitDecision::Exhausted { .. }),
        "6th attempt must be exhausted, got {decision:?}"
    );
}

#[test]
fn challenge_attempt_bucket_converges_across_challenge_ids() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let uid = user_id(20);
    let key = challenge_attempt_key(uid);

    // Same user with different challenge IDs (simulated in loop) — all land on
    // the same volatile user bucket (no per-challenge dimension in key).
    for _ in 0..5 {
        assert!(limiter.check_and_increment(&key, &policy, t0).is_allowed());
    }
    // 6th attempt exhausts, even though challenge IDs would differ.
    let decision = limiter.check_and_increment(&key, &policy, t0);
    assert!(matches!(decision, RateLimitDecision::Exhausted { .. }));
}

#[test]
fn challenge_attempt_bucket_independent_across_users() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();

    let key_a = challenge_attempt_key(user_id(21));
    let key_b = challenge_attempt_key(user_id(22));

    // Exhaust user A.
    for _ in 0..5 {
        limiter.check_and_increment(&key_a, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&key_a, &policy, t0)
        .is_allowed());

    // User B's first attempt is still allowed.
    assert!(limiter
        .check_and_increment(&key_b, &policy, t0)
        .is_allowed());
}

#[test]
fn challenge_attempt_clear_only_clears_own_bucket() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();

    let key_a = challenge_attempt_key(user_id(23));
    let key_b = challenge_attempt_key(user_id(24));

    // Exhaust both.
    for _ in 0..5 {
        limiter.check_and_increment(&key_a, &policy, t0);
        limiter.check_and_increment(&key_b, &policy, t0);
    }
    assert!(!limiter
        .check_and_increment(&key_a, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&key_b, &policy, t0)
        .is_allowed());

    // Clear only user A.
    limiter.clear_key(&key_a);

    // User A fresh, user B still exhausted.
    assert!(limiter
        .check_and_increment(&key_a, &policy, t0)
        .is_allowed());
    assert!(!limiter
        .check_and_increment(&key_b, &policy, t0)
        .is_allowed());
}

#[test]
fn challenge_attempt_key_distinct_from_other_mfa_operations() {
    let uid = user_id(25);
    let ca = challenge_attempt_key(uid);
    let confirm = confirm_key(uid);
    let regen = regen_key(uid);
    let totp = totp_change_password_key(uid);
    let combined = disable_combined_key(uid);
    let pwd = disable_password_key(uid);

    assert_ne!(ca, confirm, "ChallengeAttempt vs TotpConfirm");
    assert_ne!(ca, regen, "ChallengeAttempt vs TotpRegenerate");
    assert_ne!(ca, totp, "ChallengeAttempt vs Totp");
    assert_ne!(ca, combined, "ChallengeAttempt vs Recovery");
    assert_ne!(ca, pwd, "ChallengeAttempt vs Password");
}

// ── Window expiry ─────────────────────────────────────────────────────────

#[test]
fn mfa_bucket_resets_after_window_expiry() {
    let limiter = test_limiter();
    let policy = identity_policy();
    let t0 = Instant::now();
    let key = confirm_key(user_id(14));

    // Exhaust.
    for _ in 0..5 {
        limiter.check_and_increment(&key, &policy, t0);
    }
    assert!(!limiter.check_and_increment(&key, &policy, t0).is_allowed());

    // Window expires after 61 s.
    let t1 = t0 + Duration::from_secs(61);
    assert!(limiter.check_and_increment(&key, &policy, t1).is_allowed());
}

// ── Disabled policy baseline (contract guard) ──────────────────────────────

#[test]
fn five_per_sixty_has_budget_5() {
    let policy = identity_policy();
    assert!(!policy.is_disabled());

    let burst_size = match policy {
        RateLimitPolicy::FixedWindow { burst_size, .. } => burst_size,
        RateLimitPolicy::Disabled => 0,
    };
    assert_eq!(burst_size, 5);
}
