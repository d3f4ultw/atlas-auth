-- View-scoped, session-bound access for the dedicated password-update page.
-- The active row has no product TTL. expires_at is used as the pending
-- challenge deadline and, after promotion, as the immutable session expiry
-- backstop. AuthServer still validates the live session independently.

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_action_check;

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_action_check CHECK (action IN (
        'disable_two_factor',
        'regenerate_recovery_codes',
        'access_two_factor_management',
        'access_password_update'
    ));

ALTER TABLE sensitive_reauth_challenges
    ADD COLUMN IF NOT EXISTS access_granted_at TIMESTAMPTZ NULL;

ALTER TABLE sensitive_reauth_challenges
    ADD COLUMN IF NOT EXISTS factor_recovery_code_id UUID NULL
        REFERENCES recovery_codes (id) ON DELETE CASCADE;

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_password_update_shape_check
    CHECK (
        action <> 'access_password_update'
        OR (
            password_required = FALSE
            AND password_verified_at IS NULL
            AND password_proof_source_challenge_id IS NULL
            AND visit_expires_at IS NULL
        )
    );

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_access_grant_action_check
    CHECK (
        access_granted_at IS NULL
        OR action = 'access_password_update'
    );

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_recovery_reference_check
    CHECK (
        factor_recovery_code_id IS NULL
        OR (
            action = 'access_password_update'
            AND access_granted_at IS NOT NULL
        )
    );

CREATE INDEX IF NOT EXISTS sensitive_reauth_challenges_password_update_idx
    ON sensitive_reauth_challenges (user_id, session_id, used_at, expires_at)
    WHERE action = 'access_password_update'
      AND access_granted_at IS NOT NULL;
