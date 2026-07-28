-- 20250720000001_email_verification_tokens.up.sql
--
-- Email-verification flow token storage.
-- Stores only a SHA-256 hash of the 8-character verification code; the raw
-- code never touches the database. Rows expire after `expires_at`
-- (application code enforces the 15-minute TTL; a periodic cleanup job can
-- sweep expired rows separately).
--
-- `failed_attempts` / `locked_until` implement brute-force protection on
-- the verify endpoint: after 5 consecutive mismatches the token is locked
-- for 15 minutes (`locked_until`), during which every verify attempt is
-- rejected without touching the counters.

CREATE TABLE IF NOT EXISTS email_verification_tokens (
    id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash      TEXT         NOT NULL,
    expires_at      TIMESTAMPTZ  NOT NULL,
    used_at         TIMESTAMPTZ  NULL,
    failed_attempts INTEGER      NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ  NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS email_verification_tokens_user_id_idx
    ON email_verification_tokens (user_id);

-- Fast lookup of the most recent unexpired, unused token for a user
-- (verify flow + resend cooldown derivation from `created_at`).
CREATE INDEX IF NOT EXISTS email_verification_tokens_lookup_idx
    ON email_verification_tokens (user_id, used_at, expires_at);
