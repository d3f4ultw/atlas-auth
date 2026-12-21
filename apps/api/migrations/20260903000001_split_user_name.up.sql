-- 20260903000001_split_user_name.up.sql
--
-- Phase 1: add nullable separated name fields without changing the legacy
-- `name` column or rewriting any existing user rows. Application contracts
-- continue to use `name` until a later migration phase.

ALTER TABLE users
    ADD COLUMN first_name TEXT NULL,
    ADD COLUMN last_name  TEXT NULL;
