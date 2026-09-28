-- Add an explicit proof model for sensitive re-authentication.
-- Existing password-backed rows remain valid and retain their historical
-- password columns; provider proof is never written into password_verified_at.

ALTER TABLE sensitive_reauth_challenges
    ADD COLUMN proof_method TEXT NOT NULL DEFAULT 'local_password',
    ADD COLUMN proof_verified_at TIMESTAMPTZ NULL,
    ADD COLUMN proof_source_challenge_id UUID NULL
        REFERENCES sensitive_reauth_challenges (id) ON DELETE CASCADE;

UPDATE sensitive_reauth_challenges
SET proof_verified_at = password_verified_at
WHERE password_verified_at IS NOT NULL;

UPDATE sensitive_reauth_challenges
SET proof_source_challenge_id = password_proof_source_challenge_id
WHERE password_proof_source_challenge_id IS NOT NULL;

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_proof_method_check
        CHECK (proof_method IN ('local_password', 'google_oidc')),
    ADD CONSTRAINT sensitive_reauth_challenges_proof_shape_check
        CHECK (
            action = 'access_password_update'
            OR (
                proof_method = 'local_password'
                AND password_required = TRUE
                AND (
                    proof_verified_at IS NULL
                    OR proof_verified_at = password_verified_at
                )
            )
            OR (
                proof_method = 'google_oidc'
                AND password_required = FALSE
                AND password_verified_at IS NULL
            )
        );

CREATE INDEX sensitive_reauth_challenges_proof_source_generic_idx
    ON sensitive_reauth_challenges (proof_source_challenge_id)
    WHERE proof_source_challenge_id IS NOT NULL;

CREATE INDEX sensitive_reauth_challenges_access_visit_generic_idx
    ON sensitive_reauth_challenges (user_id, session_id, visit_expires_at)
    WHERE action = 'access_two_factor_management'
      AND proof_method IN ('local_password', 'google_oidc')
      AND proof_verified_at IS NOT NULL
      AND used_at IS NULL
      AND visit_expires_at IS NOT NULL;

-- Dedicated, one-use OIDC state for sensitive Confirm Access. Ordinary login
-- oauth_states remains isolated so this callback can never create/link users
-- or issue a new login session.
CREATE TABLE sensitive_oidc_reauth_transactions (
    id                    UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id            UUID        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    action                TEXT        NOT NULL CHECK (action = 'access_two_factor_management'),
    oauth_account_id      UUID        NOT NULL REFERENCES oauth_accounts (id) ON DELETE CASCADE,
    state_hash            TEXT        NOT NULL UNIQUE,
    browser_proof_hash    TEXT        NOT NULL,
    nonce                 TEXT        NOT NULL,
    pkce_verifier_encrypted TEXT      NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at            TIMESTAMPTZ NOT NULL,
    used_at               TIMESTAMPTZ NULL
);

CREATE INDEX sensitive_oidc_reauth_transactions_active_idx
    ON sensitive_oidc_reauth_transactions (user_id, session_id, expires_at)
    WHERE used_at IS NULL;

CREATE INDEX sensitive_oidc_reauth_transactions_account_idx
    ON sensitive_oidc_reauth_transactions (oauth_account_id, used_at, expires_at);
