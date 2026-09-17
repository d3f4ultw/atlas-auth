use chrono::{DateTime, Duration, Utc};

use crate::common::tokens;

#[test]
fn max_resends_maps_registration_origin_to_existing_cap() {
    // Given: the registration-origin challenge type.
    let challenge_type = "email_verification";

    // When: the challenge resend policy is resolved.
    let max_resends = super::max_resends_for_challenge_type(challenge_type);

    // Then: registration remains anchored to the existing cap.
    assert_eq!(max_resends, Some(super::MAX_RESENDS_PER_CHALLENGE));
}

#[test]
fn max_resends_maps_login_origin_to_three() {
    // Given: the login-origin challenge type.
    let challenge_type = "email_verification_login";

    // When: the challenge resend policy is resolved.
    let max_resends = super::max_resends_for_challenge_type(challenge_type);

    // Then: login permits three manual deliveries.
    assert_eq!(max_resends, Some(3));
}

#[test]
fn max_resends_rejects_unknown_challenge_types() {
    // Given: unrelated, empty, and prefix-similar challenge types.
    let challenge_types = ["totp", "", "email_verification_password_reset"];

    // When: each challenge resend policy is resolved.
    let max_resends = challenge_types.map(super::max_resends_for_challenge_type);

    // Then: none of the unknown types is accepted.
    assert_eq!(max_resends, [None, None, None]);
}

fn timestamp(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .expect("test timestamp must be valid RFC3339")
        .with_timezone(&Utc)
}

#[test]
fn verification_matching_preserves_pre_cutover_case_sensitivity() {
    let cutover_at = timestamp("2030-01-01T00:00:00Z");
    let pre_cutover = cutover_at - Duration::seconds(1);

    let legacy_code = "G7kP2mQ9";
    let legacy_hash = tokens::sha256_hex(legacy_code);
    assert!(super::verification_code_matches(
        legacy_code,
        &legacy_hash,
        pre_cutover,
        Some(cutover_at),
    ));
    assert!(!super::verification_code_matches(
        "G7KP2mQ9",
        &legacy_hash,
        pre_cutover,
        Some(cutover_at),
    ));

    let lowercase_hex_code = "ab12cd34";
    let lowercase_hex_hash = tokens::sha256_hex(lowercase_hex_code);
    assert!(super::verification_code_matches(
        lowercase_hex_code,
        &lowercase_hex_hash,
        pre_cutover,
        Some(cutover_at),
    ));
    assert!(!super::verification_code_matches(
        "AB12CD34",
        &lowercase_hex_hash,
        pre_cutover,
        Some(cutover_at),
    ));
}

#[test]
fn verification_matching_accepts_case_variants_for_post_cutover_hex_codes() {
    let cutover_at = timestamp("2030-01-01T00:00:00Z");
    let post_cutover = cutover_at + Duration::seconds(1);
    let code = "ab12cd34";
    let hash = tokens::sha256_hex(code);

    assert!(super::verification_code_matches(
        code,
        &hash,
        post_cutover,
        Some(cutover_at),
    ));
    assert!(super::verification_code_matches(
        "AB12CD34",
        &hash,
        post_cutover,
        Some(cutover_at),
    ));
    assert!(super::verification_code_matches(
        "aB12cD34",
        &hash,
        post_cutover,
        Some(cutover_at),
    ));
    assert!(!super::verification_code_matches(
        "AB12CD35",
        &hash,
        post_cutover,
        Some(cutover_at),
    ));
}

#[test]
fn verification_matching_does_not_fallback_without_cutover() {
    let code = "ab12cd34";
    let hash = tokens::sha256_hex(code);

    assert!(!super::verification_code_matches(
        "AB12CD34",
        &hash,
        timestamp("2030-01-01T00:00:00Z"),
        None,
    ));
}
