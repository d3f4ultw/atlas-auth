-- 20250709000004_two_factor_pending.up.sql
--
-- Phase 10: pending TOTP enrollment storage.
--
-- When a user initiates TOTP setup, an AES-256-GCM encrypted TOTP
-- secret is stored here while the user confirms a valid verification
-- code. Once confirmed, the secret is moved to `users.totp_secret_encrypted`
-- and `users.totp_enabled_at` is set; this row is then deleted.
-- If the user abandons setup or the code expires, the row is removed
-- and the secret is discarded.
--
-- `user_id` is the primary key — a user can have at most one pending
-- enrollment at any time. Restarting TOTP setup (e.g. navigating away
-- and back) overwrites the previous pending enrollment.

CREATE TABLE IF NOT EXISTS two_factor_pending (
    user_id             UUID         PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret_encrypted    TEXT         NOT NULL,
    expires_at          TIMESTAMPTZ  NOT NULL,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
