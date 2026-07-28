-- 20250709000001_totp_columns.up.sql
--
-- Phase 10: adds the two columns needed for TOTP-based two-factor
-- authentication to the existing `users` table.
--
-- `totp_secret_encrypted` holds the AES-256-GCM encrypted TOTP secret
-- key; the plaintext secret never touches the database. The column is
-- NULL by default — users who have not yet set up 2FA will have no
-- secret.
--
-- `totp_enabled_at` records the moment the user completed TOTP setup
-- (i.e. verified their first valid code). A non-NULL value is the
-- canonical "2FA is active" flag; `totp_secret_encrypted` alone only
-- means the setup was started but not yet confirmed.

ALTER TABLE IF EXISTS users
    ADD COLUMN IF NOT EXISTS totp_secret_encrypted TEXT         NULL,
    ADD COLUMN IF NOT EXISTS totp_enabled_at        TIMESTAMPTZ NULL;
