-- 20260701000001_password_reset_cycles.up.sql
--
-- Authoritative delivery-cycle state for the password-reset three-send lock.
-- One row per user, upserted on every password-reset request.
-- `confirmed_delivery_count` is incremented only after SMTP confirms delivery
-- (never decremented). When it reaches 3, `locked_until` is set to
-- NOW() + 20 minutes, blocking further deliveries until the lock expires.

CREATE TABLE IF NOT EXISTS password_reset_cycles (
    user_id                  UUID         PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    confirmed_delivery_count INTEGER      NOT NULL DEFAULT 0,
    locked_until             TIMESTAMPTZ,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
