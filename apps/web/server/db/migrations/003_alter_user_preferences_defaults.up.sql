-- Change DB-level defaults on user_preferences for future INSERTs only.
-- Existing rows are NOT modified.
-- New users will get theme = 'system' and timezone = 'auto' unless they
-- supply explicit values (or the application layer does, as in
-- ensurePreferences() in server/utils/web-db.ts).
ALTER TABLE user_preferences ALTER COLUMN theme    SET DEFAULT 'system';
ALTER TABLE user_preferences ALTER COLUMN timezone SET DEFAULT 'auto';