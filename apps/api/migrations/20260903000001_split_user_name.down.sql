-- 20260903000001_split_user_name.down.sql
--
-- Local/pre-deployment rollback for the additive Phase 1 migration. Production
-- rollbacks should leave additive columns in place and roll application code
-- back instead of discarding separated values.

ALTER TABLE users
    DROP COLUMN last_name,
    DROP COLUMN first_name;
