//! Input validation helpers for registration and login.
//!
//! Every validator returns a normalized value (where applicable) or a
//! descriptive [`AppError::Validation`] on failure. Callers do not need
//! to pre-trim or lowercase because each validator handles its own
//! normalization inline.

use crate::common::errors::AppError;

pub const NAME_PART_MAX_CODE_POINTS: usize = 100;

/// Validates and normalizes an email address.
///
/// Returns the trimmed, lowercased email on success. Validation rules:
/// - Non-empty after trimming.
/// - At most 254 characters (RFC 5321).
/// - Exactly one `@` character.
/// - Non-empty local part (before `@`).
/// - Non-empty domain part (after `@`).
pub fn validate_email(email: &str) -> Result<String, AppError> {
    let email = email.trim().to_lowercase();

    if email.is_empty() {
        return Err(AppError::Validation("email is required".into()));
    }
    if email.len() > 254 {
        return Err(AppError::Validation(
            "email must be at most 254 characters".into(),
        ));
    }

    let at_count = email.chars().filter(|&c| c == '@').count();
    if at_count != 1 {
        return Err(AppError::Validation(
            "email must contain exactly one @".into(),
        ));
    }

    let parts: Vec<&str> = email.split('@').collect();
    let local = parts[0];
    let domain = parts[1];

    if local.is_empty() {
        return Err(AppError::Validation(
            "email local part must not be empty".into(),
        ));
    }
    if domain.is_empty() {
        return Err(AppError::Validation(
            "email domain must not be empty".into(),
        ));
    }

    Ok(email)
}

/// Validates password strength.
///
/// Rules:
/// - At least 8 characters.
/// - At most 128 characters.
/// - At least one uppercase ASCII letter.
pub fn validate_password(password: &str) -> Result<(), AppError> {
    if password.len() < 8 {
        return Err(AppError::Validation(
            "password must be at least 8 characters".into(),
        ));
    }
    if password.len() > 128 {
        return Err(AppError::Validation(
            "password must be at most 128 characters".into(),
        ));
    }
    if !password.chars().any(|c| c.is_uppercase()) {
        return Err(AppError::Validation(
            "password must contain at least one uppercase letter".into(),
        ));
    }

    Ok(())
}

/// Validates an optional display name.
///
/// Returns `Ok(None)` when the input is `None` or empty after trimming,
/// and `Ok(Some(trimmed))` otherwise. Rejects names longer than 100
/// characters.
pub fn validate_name(name: Option<&str>) -> Result<Option<String>, AppError> {
    match name {
        Some(n) => {
            let n = n.trim();
            if n.len() > 100 {
                return Err(AppError::Validation(
                    "name must be at most 100 characters".into(),
                ));
            }
            if n.is_empty() {
                Ok(None)
            } else {
                Ok(Some(n.to_string()))
            }
        }
        None => Ok(None),
    }
}

/// Validates and normalizes one required registration name part.
///
/// The limit counts Unicode scalar values so the Rust and BFF boundaries can
/// agree for accented, non-Latin, and other Unicode input. Internal whitespace
/// is intentionally preserved.
pub fn validate_required_name_part(value: &str, field_name: &str) -> Result<String, AppError> {
    let value = value.trim();

    if value.is_empty() {
        return Err(AppError::Validation(format!("{field_name} is required")));
    }
    if value.chars().count() > NAME_PART_MAX_CODE_POINTS {
        return Err(AppError::Validation(format!(
            "{field_name} must be at most {NAME_PART_MAX_CODE_POINTS} characters"
        )));
    }

    Ok(value.to_string())
}


#[cfg(test)]
mod tests {
    use super::*;

    // -- email tests --

    #[test]
    fn email_normalized_to_lowercase() {
        let result = validate_email("  User@Example.COM  ").expect("valid email");
        assert_eq!(result, "user@example.com");
    }

    #[test]
    fn email_without_at_rejected() {
        assert!(validate_email("no-at-sign.com").is_err());
    }

    #[test]
    fn email_with_multiple_at_rejected() {
        assert!(validate_email("a@b@c.com").is_err());
    }

    #[test]
    fn email_empty_local_rejected() {
        assert!(validate_email("@domain.com").is_err());
    }

    #[test]
    fn email_empty_domain_rejected() {
        assert!(validate_email("local@").is_err());
    }

    #[test]
    fn email_empty_after_trim_rejected() {
        assert!(validate_email("   ").is_err());
    }

    #[test]
    fn email_exactly_254_chars_accepted() {
        // local(1) + @ + domain(252) = 254
        let local = "a";
        let domain = "b".repeat(248) + ".com"; // 248 + 4 = 252
        let email = format!("{local}@{domain}");
        assert_eq!(email.len(), 254);
        assert!(validate_email(&email).is_ok());
    }

    #[test]
    fn email_255_chars_rejected() {
        let local = "a";
        let domain = "b".repeat(249) + ".com"; // 249 + 4 = 253 → total 255
        let email = format!("{local}@{domain}");
        assert_eq!(email.len(), 255);
        assert!(validate_email(&email).is_err());
    }

    // -- password tests --

    #[test]
    fn valid_password_accepted() {
        assert!(validate_password("Abcdefg1").is_ok());
    }

    #[test]
    fn password_too_short_rejected() {
        assert!(validate_password("Ab1").is_err());
    }

    #[test]
    fn password_min_length_boundary() {
        assert!(validate_password("Abcdef1").is_err()); // 7 chars
        assert!(validate_password("Abcdefg1").is_ok()); // 8 chars
    }

    #[test]
    fn password_no_uppercase_rejected() {
        assert!(validate_password("abcdefg1").is_err());
    }

    #[test]
    fn password_no_lowercase_accepted() {
        assert!(validate_password("ABCDEFGH").is_ok());
    }

    #[test]
    fn password_no_digit_accepted() {
        assert!(validate_password("Abcdefgh").is_ok());
    }

    #[test]
    fn password_with_special_chars_accepted() {
        assert!(validate_password("A!b@c#d1").is_ok());
    }

    #[test]
    fn password_too_long_rejected() {
        let long = "A".repeat(129);
        assert!(validate_password(&long).is_err());
        let boundary = "A".repeat(128);
        assert!(validate_password(&boundary).is_ok());
    }

    // -- name tests --

    #[test]
    fn name_none_returns_none() {
        assert_eq!(validate_name(None).unwrap(), None);
    }

    #[test]
    fn name_empty_returns_none() {
        assert_eq!(validate_name(Some("   ")).unwrap(), None);
    }

    #[test]
    fn name_trimmed_and_returned() {
        assert_eq!(
            validate_name(Some(" Alice ")).unwrap(),
            Some("Alice".to_string())
        );
    }

    #[test]
    fn name_too_long_rejected() {
        let long = "a".repeat(101);
        assert!(validate_name(Some(&long)).is_err());
    }

    #[test]
    fn name_exactly_100_chars_accepted() {
        let name = "a".repeat(100);
        assert!(validate_name(Some(&name)).is_ok());
    }

    // -- required registration name-part tests --

    #[test]
    fn required_name_part_trims_but_preserves_internal_whitespace() {
        assert_eq!(
            validate_required_name_part("  María  José  ", "first name").unwrap(),
            "María  José"
        );
    }

    #[test]
    fn required_name_part_rejects_missing_and_blank_values() {
        assert!(validate_required_name_part("", "first name").is_err());
        assert!(validate_required_name_part("   ", "last name").is_err());
    }

    #[test]
    fn required_name_part_accepts_unicode_and_hyphens() {
        assert!(validate_required_name_part("Анна-Мария", "first name").is_ok());
        assert!(validate_required_name_part("山田 太郎", "last name").is_ok());
    }

    #[test]
    fn required_name_part_uses_unicode_code_point_boundary() {
        let accepted = "é".repeat(NAME_PART_MAX_CODE_POINTS);
        let rejected = format!("{}é", accepted);

        assert!(validate_required_name_part(&accepted, "first name").is_ok());
        assert!(validate_required_name_part(&rejected, "first name").is_err());
    }
}
