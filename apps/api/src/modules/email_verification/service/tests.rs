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
