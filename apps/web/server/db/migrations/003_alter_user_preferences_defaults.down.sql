-- Revert user_preferences DB-level defaults to the values originally set
-- by migration 002_create_user_preferences (theme = 'system', timezone = 'UTC').
-- Existing rows are NOT modified.
ALTER TABLE user_preferences ALTER COLUMN theme    SET DEFAULT 'system';
ALTER TABLE user_preferences ALTER COLUMN timezone SET DEFAULT 'UTC';