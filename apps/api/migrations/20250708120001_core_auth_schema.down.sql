-- 20250708120001_core_auth_schema.down.sql
--
-- Reverse of the up migration. Tables are dropped in reverse creation
-- order so dependent foreign keys are removed before their referents.
-- `IF EXISTS` guards every DROP so a partial teardown (e.g. a
-- developer dropping `oauth_accounts` manually before re-running)
-- does not abort the rest of the rollback.

DROP TABLE IF EXISTS security_events;
DROP TABLE IF EXISTS oauth_accounts;
DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;

-- The `pgcrypto` extension is intentionally left in place on rollback:
-- other migrations or shared tooling may depend on it, and Postgres
-- extensions are not free to drop in every environment.
