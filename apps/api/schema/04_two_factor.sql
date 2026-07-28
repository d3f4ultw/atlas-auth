-- =============================================================================
-- 04_two_factor.sql
-- =============================================================================
-- Consolidates:
--   apps/api/migrations/20250709000002_recovery_codes.up.sql
--   apps/api/migrations/20250709000003_auth_challenges.up.sql
--   apps/api/migrations/20250709000004_two_factor_pending.up.sql
--
-- Purpose:
--   Two-factor authentication support tables. Backup recovery codes,
--   authentication challenge tracking for rate-limiting and audit, and
--   pending TOTP enrollment storage.
--
-- Depends on: users (from 01_core_auth.sql)
-- =============================================================================

-- ===========================================================================
-- recovery_codes
-- ===========================================================================
-- Backup recovery codes for 2FA. Only SHA-256 hashes are stored; the
-- plaintext codes are shown exactly once at setup time. `used_by_ip`
-- captures the IP from which the code was consumed for audit.
CREATE TABLE IF NOT EXISTS recovery_codes (
    id         UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  TEXT         NOT NULL,
    used_at    TIMESTAMPTZ  NULL,
    used_by_ip INET         NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS recovery_codes_user_id_idx
    ON recovery_codes (user_id);

-- Fast lookup of unused recovery codes for a user during
-- 2FA challenge verification.
CREATE INDEX IF NOT EXISTS recovery_codes_user_code_lookup_idx
    ON recovery_codes (user_id, used_at);

-- ===========================================================================
-- auth_challenges
-- ===========================================================================
-- Authentication challenge tracking for rate-limiting and audit of 2FA
-- attempts. `failed_attempts` is incremented atomically by application
-- code; `used_at` is set once the challenge is successfully completed.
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

-- Lookup for active (unused, unexpired) challenges for a user.
CREATE INDEX IF NOT EXISTS auth_challenges_user_active_idx
    ON auth_challenges (user_id, used_at, expires_at);

-- ===========================================================================
-- two_factor_pending
-- ===========================================================================
-- Pending TOTP enrollment. `user_id` is the primary key — a user can
-- have at most one pending enrollment at a time. Once confirmed, the
-- secret is moved to `users.totp_secret_encrypted` and this row is
-- deleted. No separate `id` column.
CREATE TABLE IF NOT EXISTS two_factor_pending (
    user_id          UUID         PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret_encrypted TEXT         NOT NULL,
    expires_at       TIMESTAMPTZ  NOT NULL,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
