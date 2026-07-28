-- =============================================================================
-- 01_core_auth.sql
-- =============================================================================
-- Consolidates:
--   apps/api/migrations/20250708120001_core_auth_schema.up.sql  (tables + indexes)
--   apps/api/migrations/20250709000001_totp_columns.up.sql       (TOTP columns,
--                                                                 merged into
--                                                                 the `users`
--                                                                 CREATE TABLE)
--
-- Tables are created in FK-dependency order:
--   users → sessions → refresh_tokens, oauth_accounts, security_events
--
-- All DDL is idempotent via CREATE TABLE IF NOT EXISTS
-- and CREATE INDEX IF NOT EXISTS.
-- =============================================================================

-- ===========================================================================
-- users
-- ===========================================================================
-- The single source of truth for identity. `email` is unique across the
-- table so a user cannot register the same address twice. `password_hash`
-- is nullable to accommodate OAuth-only users who never set a local
-- password. `status` is a free-form TEXT (no CHECK constraint).
--
-- The last two columns (`totp_secret_encrypted`, `totp_enabled_at`) come
-- from migration 20250709000001 and are merged here so a fresh init
-- creates the table in its final shape without a separate ALTER.
CREATE TABLE IF NOT EXISTS users (
    id                    UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    email                 TEXT         NOT NULL UNIQUE,
    email_verified_at     TIMESTAMPTZ  NULL,
    password_hash         TEXT         NULL,
    name                  TEXT         NULL,
    status                TEXT         NOT NULL DEFAULT 'active',
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    totp_secret_encrypted TEXT         NULL,
    totp_enabled_at       TIMESTAMPTZ  NULL
);

-- ===========================================================================
-- sessions
-- ===========================================================================
-- One row per authenticated device / browser. `revoked_at IS NULL` means
-- the session is live; `expires_at` is the hard upper bound enforced in
-- application code.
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

-- ===========================================================================
-- refresh_tokens
-- ===========================================================================
-- Refresh tokens are stored only as a cryptographic hash; the raw value
-- never touches the database. `token_family_id` groups every rotation in
-- a single lineage; `reuse_detected_at` is non-null exactly once.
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

-- ===========================================================================
-- oauth_accounts
-- ===========================================================================
-- A many-to-one bridge from `users` to external identity providers.
-- `(provider, provider_account_id)` is the natural lookup key and is
-- uniquely indexed.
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

-- ===========================================================================
-- security_events
-- ===========================================================================
-- Append-only audit log. `user_id` and `session_id` are nullable on
-- purpose: pre-login events have no user yet, and post-deletion events
-- must still be visible. The `metadata` JSONB column carries event-
-- specific payloads.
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

CREATE INDEX IF NOT EXISTS security_events_created_at_idx
    ON security_events (created_at DESC);
