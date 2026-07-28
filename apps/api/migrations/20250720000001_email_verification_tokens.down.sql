-- 20250720000001_email_verification_tokens.down.sql
DROP INDEX IF EXISTS email_verification_tokens_lookup_idx;
DROP INDEX IF EXISTS email_verification_tokens_user_id_idx;
DROP TABLE IF EXISTS email_verification_tokens;
