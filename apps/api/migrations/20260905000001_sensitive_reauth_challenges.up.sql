-- 20260905000001_sensitive_reauth_challenges.up.sql
--
-- Short-lived server-side authorization state for sensitive 2FA actions.
-- The browser receives only an opaque HttpOnly cookie handle.  Raw passwords,
-- TOTP codes, recovery codes, and proof tokens are never stored here.

CREATE TABLE IF NOT EXISTS sensitive_reauth_challenges (
    id                    UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id               UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id            UUID        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    action                TEXT        NOT NULL CHECK (action IN (
        'disable_two_factor',
        'regenerate_recovery_codes'
    )),
    password_required     BOOLEAN     NOT NULL,
    password_verified_at  TIMESTAMPTZ NULL,
    expires_at            TIMESTAMPTZ NOT NULL,
    used_at               TIMESTAMPTZ NULL,
    failed_attempts       INTEGER     NOT NULL DEFAULT 0,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS sensitive_reauth_challenges_active_idx
    ON sensitive_reauth_challenges (user_id, session_id, action, used_at, expires_at);

CREATE INDEX IF NOT EXISTS sensitive_reauth_challenges_session_idx
    ON sensitive_reauth_challenges (session_id, used_at, expires_at);
