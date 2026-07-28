-- 20250716000001_email_change_tokens.up.sql
--
-- Email-change flow token storage.
-- Stores only a SHA-256 hash of the verification code; the raw code never
-- touches the database. The requested new email address is kept alongside
-- the hash so the confirm step can verify the email matches the token.
-- Rows expire after `expires_at` (application code enforces the TTL;
-- a periodic cleanup job can sweep expired rows separately).

CREATE TABLE IF NOT EXISTS email_change_tokens (
    id         UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    new_email  TEXT         NOT NULL,
    token_hash TEXT         NOT NULL,
    expires_at TIMESTAMPTZ  NOT NULL,
    used_at    TIMESTAMPTZ  NULL,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS email_change_tokens_user_id_idx
    ON email_change_tokens (user_id);

CREATE INDEX IF NOT EXISTS email_change_tokens_token_hash_idx
    ON email_change_tokens (token_hash);

-- Fast lookup of the most recent unexpired, unused token for a user.
CREATE INDEX IF NOT EXISTS email_change_tokens_lookup_idx
    ON email_change_tokens (user_id, used_at, expires_at);
