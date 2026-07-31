//! Typed rate-limit policies.
//!
//! Every route group is assigned a [`RateLimitPolicy`] that defines its
//! fixed-window budget or explicitly marks it as disabled (no-op). The
//! existing `10/60` and `5/60` Governor values are preserved by named
//! constructors that mirror them exactly.

use std::time::Duration;

/// A rate-limit policy for a single route or route group.
///
/// # Disabled policy
///
/// A [`Disabled`](RateLimitPolicy::Disabled) policy is the typed representation
/// of "no numeric limit currently configured." The limiter always returns
/// [`Allowed`](super::RateLimitDecision::Allowed) for disabled policies, and
/// the variant serves as an explicit integration point for future configuration
/// without inventing a number today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitPolicy {
    /// Fixed-window: at most `burst_size` requests allowed within
    /// `window_seconds`. Mirrors the existing `tower_governor` semantics.
    FixedWindow {
        burst_size: u32,
        window_seconds: u64,
    },
    /// Policy is explicitly not configured for this route. The limiter
    /// performs a no-op (always allows). This is the correct variant for
    /// endpoints that currently have no numeric limit.
    Disabled,
}

impl RateLimitPolicy {
    /// A fixed-window policy: `burst_size` requests per `per_seconds` seconds.
    ///
    /// This mirrors the existing `governor` construction in
    /// [`make_governor_layer`](crate::common::middleware::make_governor_layer).
    pub const fn fixed(burst_size: u32, per_seconds: u64) -> Self {
        Self::FixedWindow {
            burst_size,
            window_seconds: per_seconds,
        }
    }

    /// The canonical `10/60` policy used by auth, password-reset, OAuth,
    /// and email-verification verify routes.
    pub const fn ten_per_sixty() -> Self {
        Self::fixed(10, 60)
    }

    /// The canonical `5/60` policy used by email-verification send/resend
    /// and MFA challenge-verify routes.
    pub const fn five_per_sixty() -> Self {
        Self::fixed(5, 60)
    }

    /// A disabled (no-op) policy. The limiter always returns `Allowed`.
    pub const fn disabled() -> Self {
        Self::Disabled
    }

    /// Returns `true` when the policy is [`Disabled`](RateLimitPolicy::Disabled).
    pub const fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// Window duration as a [`Duration`], or `None` when disabled.
    pub fn window_duration(&self) -> Option<Duration> {
        match self {
            Self::FixedWindow { window_seconds, .. } => Some(Duration::from_secs(*window_seconds)),
            Self::Disabled => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_per_sixty_mirrors_governor_10_6() {
        let policy = RateLimitPolicy::ten_per_sixty();
        assert_eq!(
            policy,
            RateLimitPolicy::FixedWindow {
                burst_size: 10,
                window_seconds: 60
            }
        );
        assert!(!policy.is_disabled());
    }

    #[test]
    fn five_per_sixty_mirrors_governor_5_12() {
        let policy = RateLimitPolicy::five_per_sixty();
        assert_eq!(
            policy,
            RateLimitPolicy::FixedWindow {
                burst_size: 5,
                window_seconds: 60
            }
        );
        assert!(!policy.is_disabled());
    }

    #[test]
    fn disabled_policy_is_disabled() {
        assert!(RateLimitPolicy::disabled().is_disabled());
    }

    #[test]
    fn disabled_policy_has_no_window() {
        assert_eq!(RateLimitPolicy::disabled().window_duration(), None);
    }

    #[test]
    fn fixed_policy_has_window() {
        let policy = RateLimitPolicy::fixed(3, 30);
        assert_eq!(policy.window_duration(), Some(Duration::from_secs(30)));
    }
}
