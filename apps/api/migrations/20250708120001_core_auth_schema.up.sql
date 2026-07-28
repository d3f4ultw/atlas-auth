-- 20250708120001_core_auth_schema.up.sql
--
-- Phase 2 schema: the five tables that back every authentication flow
-- the API will expose (sessions, refresh-token rotation, OAuth linking,
-- security event audit log). All timestamps use `TIMESTAMPTZ` so the
-- server, database, and clients can live in different timezones without
-- the application code having to translate.
--
-- UUIDs are generated with `gen_random_uuid()` from the `pgcrypto`
-- extension (available on every supported Postgres version). The
-- extension is created idempotently so the migration is safe to re-run
-- during local bootstrapping.
--
-- Foreign-key cascade rules:
--   * User-owned rows (`sessions`, `refresh_tokens`, `oauth_accounts`)
--     cascade-delete with the owning `users` row — when a user is
--     hard-deleted, their sessions and tokens must not linger.
--   * Audit-log rows (`security_events`) SET NULL on user/session
--     delete so the historical record survives the actor being removed.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- users
-- ---------------------------------------------------------------------------
-- The single source of truth for identity. `email` is unique across the
-- table so a user cannot register the same address twice. `password_hash`
-- is nullable to accommodate OAuth-only users who never set a local
-- password. `status` is a free-form TEXT (no CHECK constraint yet) so
-- future phases can introduce states like `pending_verification`,
-- `disabled`, `locked` without a schema migration.
CREATE TABLE IF NOT EXISTS users (
    id               UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    email            TEXT         NOT NULL UNIQUE,
    email_verified_at TIMESTAMPTZ NULL,
    password_hash    TEXT         NULL,
    name             TEXT         NULL,
    status           TEXT         NOT NULL DEFAULT 'active',
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- sessions
-- ---------------------------------------------------------------------------
-- One row per authenticated device / browser. `user_agent` and
-- `ip_address` are captured at login time for the audit trail and
-- for "where am I logged in" UI surfaces. `revoked_at IS NULL` means
-- the session is live; `expires_at` is the hard upper bound enforced
-- in application code (and optionally via a periodic background job).
CREATE TABLE IF NOT EXISTS sessions (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    user_agent   TEXT        NULL,
    ip_address   INET        NULL,
    last_seen_at TIMESTAMPTZ NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions (user_id);

-- ---------------------------------------------------------------------------
-- refresh_tokens
-- ---------------------------------------------------------------------------
-- Refresh tokens are stored only as a cryptographic hash; the raw value
-- never touches the database. `token_family_id` groups every rotation
-- in a single lineage: when one token is reused, the whole family is
-- revoked. `previous_token_hash` is the parent link in the rotation
-- chain and lets us reconstruct the lineage for forensic queries.
-- `reuse_detected_at` is non-null exactly once: when the rotation logic
-- spots an attempt to redeem an already-used token.
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id          UUID        NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    token_hash          TEXT        NOT NULL UNIQUE,
    token_family_id     UUID        NOT NULL,
    previous_token_hash TEXT        NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ NULL,
    revoked_at          TIMESTAMPTZ NULL,
    reuse_detected_at   TIMESTAMPTZ NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS refresh_tokens_session_id_idx
    ON refresh_tokens (session_id);

CREATE INDEX IF NOT EXISTS refresh_tokens_token_family_id_idx
    ON refresh_tokens (token_family_id);

-- ---------------------------------------------------------------------------
-- oauth_accounts
-- ---------------------------------------------------------------------------
-- A many-to-one bridge from `users` to external identity providers.
-- `(provider, provider_account_id)` is the natural lookup key and is
-- uniquely indexed so a single provider account cannot be linked to
-- two different local users. `provider_email` and
-- `provider_email_verified` capture whatever the upstream provider
-- asserted at link time; the application still owns the local
-- `users.email_verified_at` flag.
CREATE TABLE IF NOT EXISTS oauth_accounts (
    id                     UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    provider               TEXT        NOT NULL,
    provider_account_id    TEXT        NOT NULL,
    provider_email         TEXT        NULL,
    provider_email_verified BOOLEAN    NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT oauth_accounts_provider_provider_account_id_key
        UNIQUE (provider, provider_account_id)
);

-- ---------------------------------------------------------------------------
-- security_events
-- ---------------------------------------------------------------------------
-- Append-only audit log. `user_id` and `session_id` are nullable on
-- purpose: pre-login events (failed registration attempt, bot-flagged
-- sign-up) have no user yet, and post-deletion events must still be
-- visible for forensic review. The `metadata` JSONB column carries
-- event-specific payloads (e.g. IP geolocation, Turnstile verdict,
-- failed attempt count) without forcing a column for every shape.
CREATE TABLE IF NOT EXISTS security_events (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID        NULL REFERENCES users (id) ON DELETE SET NULL,
    session_id UUID        NULL REFERENCES sessions (id) ON DELETE SET NULL,
    event_type TEXT        NOT NULL,
    ip_address INET        NULL,
    user_agent TEXT        NULL,
    metadata   JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS security_events_user_id_idx
    ON security_events (user_id);

CREATE INDEX IF NOT EXISTS security_events_session_id_idx
    ON security_events (session_id);

-- Time-range scans on the audit log are the common access pattern
-- ("events for user X in the last 24h"), so `created_at` gets its
-- own descending index to keep range queries cheap as the table grows.
CREATE INDEX IF NOT EXISTS security_events_created_at_idx
    ON security_events (created_at DESC);
