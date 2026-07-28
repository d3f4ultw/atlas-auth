-- 20250708120002_password_reset_tokens.up.sql
--
-- Phase 8: password reset token storage.
-- Stores only a SHA-256 hash of the reset code; the raw code never
-- touches the database. Rows are deleted on use or expire naturally
-- after `expires_at` (application code enforces the TTL; a periodic
-- cleanup job can sweep expired rows separately).

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id         UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash TEXT         NOT NULL,
    expires_at TIMESTAMPTZ  NOT NULL,
    used_at    TIMESTAMPTZ  NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS password_reset_tokens_user_id_idx
    ON password_reset_tokens (user_id);

CREATE INDEX IF NOT EXISTS password_reset_tokens_token_hash_idx
    ON password_reset_tokens (token_hash);

-- Fast lookup of the most recent unexpired, unused token for a user.
CREATE INDEX IF NOT EXISTS password_reset_tokens_lookup_idx
    ON password_reset_tokens (user_id, used_at, expires_at);
