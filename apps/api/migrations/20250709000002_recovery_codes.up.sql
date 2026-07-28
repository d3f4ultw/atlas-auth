-- 20250709000002_recovery_codes.up.sql
--
-- Phase 10: backup recovery codes for two-factor authentication.
--
-- Each user receives a set of one-time-use recovery codes when they
-- enable 2FA. Only SHA-256 hashes are stored here — the plaintext
-- codes are shown to the user exactly once at setup time and must
-- be saved offline.
--
-- `used_at IS NULL` means the code is still available. Once used, the
-- row is marked (never deleted) and the application compares `code_hash`
-- against the SHA-256 hash of the user-submitted code.
--
-- `used_by_ip` captures the IP address from which the code was
-- consumed for the audit trail.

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
