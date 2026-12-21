-- Keep the original expires_at as the pending Confirm Access deadline.
-- A successful password proof promotes an access row into a management visit
-- with its own bounded lifetime so the old 300-second challenge window does
-- not become the normal password-reprompt timer.

ALTER TABLE sensitive_reauth_challenges
    ADD COLUMN visit_expires_at TIMESTAMPTZ NULL;

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_visit_expires_action_check
    CHECK (
        visit_expires_at IS NULL
        OR action = 'access_two_factor_management'
    );

CREATE INDEX sensitive_reauth_challenges_access_visit_idx
    ON sensitive_reauth_challenges (user_id, session_id, visit_expires_at)
    WHERE action = 'access_two_factor_management'
      AND password_required = TRUE
      AND password_verified_at IS NOT NULL
      AND used_at IS NULL
      AND visit_expires_at IS NOT NULL;
