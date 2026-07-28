-- 20250709000003_auth_challenges.up.sql
--
-- Phase 10: authentication challenge tracking for rate-limiting and
-- audit of two-factor authentication attempts.
--
-- Each row represents a distinct challenge that a user must complete
-- during a sensitive operation (login with 2FA, password reset with
-- 2FA, etc.). `challenge_type` defaults to `totp` for login-based
-- 2FA challenges.
--
-- `failed_attempts` is incremented atomically by application code;
-- when it exceeds the configured threshold, the challenge is treated
-- as expired regardless of `expires_at`. `used_at` is set once the
-- challenge is successfully completed.

CREATE TABLE IF NOT EXISTS auth_challenges (
    id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    challenge_type  TEXT         NOT NULL DEFAULT 'totp',
    failed_attempts INTEGER      NOT NULL DEFAULT 0,
    expires_at      TIMESTAMPTZ  NOT NULL,
    used_at         TIMESTAMPTZ  NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS auth_challenges_user_id_idx
    ON auth_challenges (user_id);

-- Lookup for active (unused, unexpired) challenges for a user during
-- 2FA verification.
CREATE INDEX IF NOT EXISTS auth_challenges_user_active_idx
    ON auth_challenges (user_id, used_at, expires_at);
