-- =============================================================================
-- 00_extensions.sql
-- =============================================================================
-- Consolidates:
--   apps/api/migrations/20250708120001_core_auth_schema.up.sql
--     (CREATE EXTENSION IF NOT EXISTS pgcrypto;)
--
-- Purpose:
--   Enable the pgcrypto extension which provides `gen_random_uuid()` used
--   as the DEFAULT for every UUID primary key in the schema.
--
-- Idempotent: safe to re-run on an already-initialized database.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;
