-- 20260701000002_password_reset_delivery_reservations.up.sql
--
-- Lightweight reservation table for in-flight password-reset deliveries.
-- Each row represents one pending delivery that has been given a token but
-- whose SMTP hand-off has not yet completed (success or failure).
--
-- Pending reservations do NOT increment `confirmed_delivery_count` in
-- `password_reset_cycles` — only a confirmed SMTP success does.
-- Stale rows (older than 5 minutes) are cleaned up on the next request
-- before counting active reservations.

CREATE TABLE IF NOT EXISTS password_reset_delivery_reservations (
    token_id   UUID         PRIMARY KEY,
    user_id    UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reservations_user_id
    ON password_reset_delivery_reservations (user_id);
