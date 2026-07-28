-- Migration tracking table. Created first so the runner can register
-- subsequent migrations. Idempotent.
CREATE TABLE IF NOT EXISTS web_schema_migrations (
    version     TEXT        PRIMARY KEY,
    name        TEXT        NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);