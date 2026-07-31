//! Bounded volatile rate limiter with typed keys and policies.
//!
//! This module provides the Phase 2 shared primitive: a concurrency-safe,
//! in-process, bounded, expiring identity/IP bucket store. It is additive
//! to the existing `tower_governor` layers and does not replace them.
//!
//! # Key safety
//!
//! [`RateLimitKey`] variants are opaque and safe to log. The
//! [`DigestProvider`] trait ensures sensitive identity material
//! (normalized emails) is converted to keyed HMAC-SHA256 digests before
//! entering the limiter. Raw emails, tokens, and secrets never appear
//! in limiter keys, debug output, or error messages.

pub mod digest;
pub mod key;
pub mod limiter;
pub mod policy;

#[cfg(test)]
mod login_rate_limit_tests;
#[cfg(test)]
mod mfa_rate_limit_tests;
#[cfg(test)]
mod password_change_rate_limit_tests;
#[cfg(test)]
mod password_reset_rate_limit_tests;
#[cfg(test)]
mod refresh_rate_limit_tests;
#[cfg(test)]
mod registration_rate_limit_tests;

pub use digest::{DigestProvider, HmacSha256Digest, TestDigest};
pub use key::{RateLimitFlow, RateLimitKey};
pub use limiter::{RateLimitDecision, VolatileRateLimiter};
pub use policy::RateLimitPolicy;
