-- 20250709000001_totp_columns.down.sql
ALTER TABLE IF EXISTS users
    DROP COLUMN IF EXISTS totp_enabled_at,
    DROP COLUMN IF EXISTS totp_secret_encrypted;
