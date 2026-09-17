//! Typed, opaque rate-limit keys.
//!
//! Every key variant encodes a namespace (what kind of identity) and an opaque
//! identifier. The [`Display`] and [`Debug`] impls intentionally reveal only
//! safe metadata — never raw email addresses, tokens, codes, or secrets.

use std::fmt;
use std::net::IpAddr;

use uuid::Uuid;

use crate::common::middleware::CanonicalClientIp;

/// Exhaustive flow namespace for Composite-scoped identity keys.
///
/// Each variant represents a distinct authentication flow.  When used inside
/// a [`RateLimitKey::Composite`] together with an identity variant (e.g.
/// [`AccountDigest`](RateLimitKey::AccountDigest)), it guarantees that the same
/// identity cannot collide across flows (login, registration, reset, MFA,
/// OAuth, refresh, or session mutations).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitFlow {
    Login,
    Registration,
    Refresh,
    PasswordReset,
    PasswordChange,
    EmailVerification,
    Mfa,
    OAuth,
    Session,
}

impl fmt::Display for RateLimitFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Login => f.write_str("login"),
            Self::Registration => f.write_str("register"),
            Self::Refresh => f.write_str("refresh"),
            Self::PasswordReset => f.write_str("password_reset"),
            Self::PasswordChange => f.write_str("password_change"),
            Self::EmailVerification => f.write_str("email_verification"),
            Self::Mfa => f.write_str("mfa"),
            Self::OAuth => f.write_str("oauth"),
            Self::Session => f.write_str("session"),
        }
    }
}

/// Distinguishes MFA proof categories so TOTP/recovery/password failure
/// counters are internally separable within [`RateLimitFlow::Mfa`].
///
/// Each variant names a specific MFA mutation gate.  The variants are
/// opaque typed discriminants — no TOTP code, recovery code, password,
/// or secret material ever enters any key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MfaOperation {
    /// TOTP code verification failure during password change.
    Totp,
    /// TOTP code verification failure during enrollment confirmation.
    TotpConfirm,
    /// TOTP code verification failure during recovery-code regeneration.
    TotpRegenerate,
    /// Recovery-code lookup/consume failure (disable 2FA fallback when
    /// TOTP is invalid and the recovery code also fails).
    Recovery,
    /// Password verification failure (disable 2FA password gate).
    Password,
    /// TOTP/recovery verification failure during step-up challenge verification.
    /// Volatile cross-challenge user bucket; does not replace the persistent
    /// per-challenge failure counter.
    ChallengeAttempt,
    /// TOTP/recovery verification failure while granting password-update
    /// page access. Kept separate from Two-Factor management operations.
    PasswordUpdate,
}

impl fmt::Display for MfaOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Totp => f.write_str("totp"),
            Self::TotpConfirm => f.write_str("totp_confirm"),
            Self::TotpRegenerate => f.write_str("totp_regenerate"),
            Self::Recovery => f.write_str("recovery"),
            Self::Password => f.write_str("password"),
            Self::ChallengeAttempt => f.write_str("challenge_attempt"),
            Self::PasswordUpdate => f.write_str("password_update"),
        }
    }
}

/// A namespaced, opaque key used as the bucket identity in a [`super::VolatileRateLimiter`].
///
/// Constructed by callers using safe helpers; the limiter itself never inspects
/// the inner value beyond equality/hashing.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum RateLimitKey {
    /// Canonical IP address (all-attempt route budget). IPv6-mapped IPv4
    /// addresses must be normalized to IPv4 before constructing this key.
    Ip(IpAddr),
    /// Opaque keyed digest of a normalized email. This is already a hex string
    /// produced by a [`super::DigestProvider`]; the raw email was never stored.
    AccountDigest(String),
    /// User primary-key identity.
    UserId(Uuid),
    /// Session identity.
    SessionId(Uuid),
    /// Refresh-token-family identity (stable across rotations).
    TokenFamily(Uuid),
    /// Challenge identity (TOTP, email-verification, etc.).
    ChallengeId(Uuid),
    /// Typed flow-scoped namespace marker.  Used inside [`Composite`] keys
    /// to prevent collision across flows while keeping the same identity
    /// variant (e.g. account digest shared between login and registration).
    Flow(RateLimitFlow),
    /// MFA proof category discriminant — keeps TOTP/recovery/password
    /// failures internally separable within a single flow.
    MfaOperation(MfaOperation),
    /// Composite key for multi-axis identity (e.g. user+session+challenge).
    Composite(Box<[RateLimitKey]>),
}

impl fmt::Display for RateLimitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "ip:{ip}"),
            Self::AccountDigest(d) => {
                let prefix = if d.len() > 8 { &d[..8] } else { d };
                write!(f, "account:{prefix}")
            }
            Self::UserId(id) => write!(f, "user:{id}"),
            Self::SessionId(id) => write!(f, "session:{id}"),
            Self::TokenFamily(id) => write!(f, "token_family:{id}"),
            Self::ChallengeId(id) => write!(f, "challenge:{id}"),
            Self::Flow(flow) => write!(f, "flow:{flow}"),
            Self::MfaOperation(op) => write!(f, "mfa_op:{op}"),
            Self::Composite(keys) => {
                write!(f, "composite[")?;
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        write!(f, ",")?;
                    }
                    write!(f, "{k}")?;
                }
                write!(f, "]")
            }
        }
    }
}

impl fmt::Debug for RateLimitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "Ip({ip:?})"),
            Self::AccountDigest(d) => {
                let prefix = if d.len() > 8 { &d[..8] } else { d };
                write!(f, "AccountDigest({prefix}...)")
            }
            Self::UserId(id) => write!(f, "UserId({id})"),
            Self::SessionId(id) => write!(f, "SessionId({id})"),
            Self::TokenFamily(id) => write!(f, "TokenFamily({id})"),
            Self::ChallengeId(id) => write!(f, "ChallengeId({id})"),
            Self::Flow(flow) => write!(f, "Flow({flow})"),
            Self::MfaOperation(op) => write!(f, "MfaOperation({op:?})"),
            Self::Composite(keys) => write!(f, "Composite({})", keys.len()),
        }
    }
}

impl From<CanonicalClientIp> for RateLimitKey {
    fn from(ip: CanonicalClientIp) -> Self {
        RateLimitKey::Ip(ip.ip())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn ip_key_displays_ip_not_raw_header() {
        let key = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        let rendered = format!("{key}");
        assert_eq!(rendered, "ip:192.168.1.1");
        // Must not contain raw header fragments.
        assert!(!rendered.contains("X-Forwarded"));
        assert!(!rendered.contains("x-auth"));
    }

    #[test]
    fn ipv6_key_displays_normalized() {
        let key = RateLimitKey::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        let rendered = format!("{key}");
        assert!(rendered.starts_with("ip:"));
    }

    #[test]
    fn account_digest_shows_only_prefix() {
        let digest = "a".repeat(64);
        let key = RateLimitKey::AccountDigest(digest);
        let rendered = format!("{key}");
        // Must start with "account:" prefix.
        assert!(rendered.starts_with("account:"));
        // Must NOT leak the full 64-char digest.
        assert!(rendered.len() < 20, "rendered: {rendered}");
    }

    #[test]
    fn account_digest_short_digest_shows_full() {
        let digest = "abc";
        let key = RateLimitKey::AccountDigest(digest.to_string());
        let rendered = format!("{key}");
        assert_eq!(rendered, "account:abc");
    }

    #[test]
    fn user_id_key_renders_uuid() {
        let id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let key = RateLimitKey::UserId(id);
        let rendered = format!("{key}");
        assert_eq!(rendered, "user:550e8400-e29b-41d4-a716-446655440000");
    }

    #[test]
    fn session_id_key_renders_uuid() {
        let id = Uuid::parse_str("660e8400-e29b-41d4-a716-446655440001").unwrap();
        let key = RateLimitKey::SessionId(id);
        let rendered = format!("{key}");
        assert_eq!(rendered, "session:660e8400-e29b-41d4-a716-446655440001");
    }

    #[test]
    fn token_family_key_renders_uuid() {
        let id = Uuid::parse_str("770e8400-e29b-41d4-a716-446655440002").unwrap();
        let key = RateLimitKey::TokenFamily(id);
        let rendered = format!("{key}");
        assert_eq!(
            rendered,
            "token_family:770e8400-e29b-41d4-a716-446655440002"
        );
    }

    #[test]
    fn challenge_id_key_renders_uuid() {
        let id = Uuid::parse_str("880e8400-e29b-41d4-a716-446655440003").unwrap();
        let key = RateLimitKey::ChallengeId(id);
        let rendered = format!("{key}");
        assert_eq!(rendered, "challenge:880e8400-e29b-41d4-a716-446655440003");
    }

    #[test]
    fn composite_key_renders_all_children() {
        let user =
            RateLimitKey::UserId(Uuid::parse_str("990e8400-e29b-41d4-a716-446655440004").unwrap());
        let ip = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let key = RateLimitKey::Composite(Box::new([user.clone(), ip.clone()]));
        let rendered = format!("{key}");
        assert!(rendered.starts_with("composite["));
        assert!(rendered.contains("user:"));
        assert!(rendered.contains("ip:"));
    }

    #[test]
    fn debug_redacts_account_digest_and_composites() {
        let digest = "f".repeat(64);
        let key = RateLimitKey::AccountDigest(digest);
        let debugged = format!("{key:?}");
        // Must show namespace + short prefix, never full 64-char value.
        assert!(debugged.starts_with("AccountDigest("));
        assert!(!debugged.contains('@'), "raw email in debug: {debugged}");
        assert!(
            debugged.len() < 30,
            "debug too long (leaks full digest): {debugged}"
        );

        // Composite shows count, not children.
        let ip = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let comp = RateLimitKey::Composite(Box::new([ip]));
        let cdebug = format!("{comp:?}");
        assert!(cdebug.contains("Composite(1)"), "composite debug: {cdebug}");
        assert!(
            !cdebug.contains("10.0.0.1"),
            "composite leaked child: {cdebug}"
        );
    }

    #[test]
    fn different_namespaces_are_not_equal() {
        let id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let user_key = RateLimitKey::UserId(id);
        let session_key = RateLimitKey::SessionId(id);
        // Same Uuid, different namespace → not equal.
        assert_ne!(user_key, session_key);
    }

    #[test]
    fn same_namespace_same_id_are_equal() {
        let id1 =
            RateLimitKey::UserId(Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap());
        let id2 =
            RateLimitKey::UserId(Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap());
        assert_eq!(id1, id2);
    }

    #[test]
    fn from_canonical_client_ip_ipv4() {
        use std::net::Ipv4Addr;
        let canonical = CanonicalClientIp::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let key: RateLimitKey = canonical.into();
        assert_eq!(
            key,
            RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
    }

    #[test]
    fn from_canonical_client_ip_ipv6() {
        use std::net::Ipv6Addr;
        let addr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let canonical = CanonicalClientIp::new(addr);
        let key: RateLimitKey = canonical.into();
        assert_eq!(key, RateLimitKey::Ip(addr));
    }

    #[test]
    fn canonical_ip_keys_are_independent() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let v4 = CanonicalClientIp::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)));
        let v6 = CanonicalClientIp::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
        let k1: RateLimitKey = v4.into();
        let k2: RateLimitKey = v6.into();
        assert_ne!(k1, k2);
    }

    #[test]
    fn flow_key_displays_name() {
        let key = RateLimitKey::Flow(RateLimitFlow::Login);
        assert_eq!(format!("{key}"), "flow:login");
    }

    #[test]
    fn flow_key_debug_shows_name() {
        let key = RateLimitKey::Flow(RateLimitFlow::Login);
        let debugged = format!("{key:?}");
        assert_eq!(debugged, "Flow(login)");
    }

    #[test]
    fn flow_scoped_account_keys_are_independent() {
        // Same account digest, different flows → distinct keys.
        let digest = "abc123def456";
        let login_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Login),
            RateLimitKey::AccountDigest(digest.to_string()),
        ]));
        let register_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Registration),
            RateLimitKey::AccountDigest(digest.to_string()),
        ]));
        assert_ne!(login_key, register_key);
    }

    #[test]
    fn same_flow_and_digest_produce_same_key() {
        let digest = "abc123def456";
        let k1 = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Login),
            RateLimitKey::AccountDigest(digest.to_string()),
        ]));
        let k2 = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Login),
            RateLimitKey::AccountDigest(digest.to_string()),
        ]));
        assert_eq!(k1, k2);
    }

    #[test]
    fn flow_composite_renders_all_children() {
        let digest = "abc123def4567890";
        let key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Login),
            RateLimitKey::AccountDigest(digest.to_string()),
        ]));
        let rendered = format!("{key}");
        assert!(rendered.starts_with("composite["));
        assert!(rendered.contains("flow:login"));
        assert!(rendered.contains("account:"));
    }

    #[test]
    fn mfa_totp_displays_totp() {
        assert_eq!(format!("{}", MfaOperation::Totp), "totp");
    }

    #[test]
    fn mfa_totp_confirm_displays_totp_confirm() {
        assert_eq!(format!("{}", MfaOperation::TotpConfirm), "totp_confirm");
    }

    #[test]
    fn mfa_totp_regenerate_displays_totp_regenerate() {
        assert_eq!(
            format!("{}", MfaOperation::TotpRegenerate),
            "totp_regenerate"
        );
    }

    #[test]
    fn mfa_recovery_displays_recovery() {
        assert_eq!(format!("{}", MfaOperation::Recovery), "recovery");
    }

    #[test]
    fn mfa_password_displays_password() {
        assert_eq!(format!("{}", MfaOperation::Password), "password");
    }

    #[test]
    fn mfa_challenge_attempt_displays_challenge_attempt() {
        assert_eq!(
            format!("{}", MfaOperation::ChallengeAttempt),
            "challenge_attempt"
        );
    }

    #[test]
    fn mfa_password_update_displays_password_update() {
        assert_eq!(
            format!("{}", MfaOperation::PasswordUpdate),
            "password_update"
        );
    }

    #[test]
    fn mfa_all_variants_are_pairwise_distinct() {
        let all = [
            MfaOperation::Totp,
            MfaOperation::TotpConfirm,
            MfaOperation::TotpRegenerate,
            MfaOperation::Recovery,
            MfaOperation::Password,
            MfaOperation::ChallengeAttempt,
            MfaOperation::PasswordUpdate,
        ];
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j], "variant {} == {} must not hold", i, j);
            }
        }
    }

    #[test]
    fn mfa_totp_key_debug_contains_variant_name() {
        let key = RateLimitKey::MfaOperation(MfaOperation::Totp);
        assert_eq!(format!("{key:?}"), "MfaOperation(Totp)");
    }

    #[test]
    fn mfa_totp_confirm_key_debug_contains_variant_name() {
        let key = RateLimitKey::MfaOperation(MfaOperation::TotpConfirm);
        assert_eq!(format!("{key:?}"), "MfaOperation(TotpConfirm)");
    }

    #[test]
    fn mfa_totp_regenerate_key_debug_contains_variant_name() {
        let key = RateLimitKey::MfaOperation(MfaOperation::TotpRegenerate);
        assert_eq!(format!("{key:?}"), "MfaOperation(TotpRegenerate)");
    }

    #[test]
    fn mfa_operation_debug_variants_are_distinct() {
        let all = [
            (MfaOperation::Totp, "Totp"),
            (MfaOperation::TotpConfirm, "TotpConfirm"),
            (MfaOperation::TotpRegenerate, "TotpRegenerate"),
            (MfaOperation::Recovery, "Recovery"),
            (MfaOperation::Password, "Password"),
            (MfaOperation::ChallengeAttempt, "ChallengeAttempt"),
            (MfaOperation::PasswordUpdate, "PasswordUpdate"),
        ];
        for (variant, expected) in &all {
            let key = RateLimitKey::MfaOperation(*variant);
            assert_eq!(
                format!("{key:?}"),
                format!("MfaOperation({expected})"),
                "unexpected debug for {expected}",
            );
        }
    }

    #[test]
    fn mfa_operation_display_values_are_distinct() {
        let all = [
            (MfaOperation::Totp, "totp"),
            (MfaOperation::TotpConfirm, "totp_confirm"),
            (MfaOperation::TotpRegenerate, "totp_regenerate"),
            (MfaOperation::Recovery, "recovery"),
            (MfaOperation::Password, "password"),
            (MfaOperation::ChallengeAttempt, "challenge_attempt"),
            (MfaOperation::PasswordUpdate, "password_update"),
        ];
        let mut seen = std::collections::HashSet::new();
        for (variant, expected) in &all {
            let display = format!("{variant}");
            assert_eq!(&display, expected, "unexpected display for {expected}");
            assert!(
                seen.insert(display.clone()),
                "duplicate display value: {display}",
            );
        }
    }
}
