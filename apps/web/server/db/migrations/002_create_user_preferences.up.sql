CREATE TABLE IF NOT EXISTS user_preferences (
    id                  UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    auth_user_id        UUID        NOT NULL UNIQUE,
    theme               TEXT        NOT NULL DEFAULT 'system',
    locale              TEXT        NOT NULL DEFAULT 'en',
    timezone            TEXT        NOT NULL DEFAULT 'UTC',
    email_notifications BOOLEAN     NOT NULL DEFAULT true,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_preferences_auth_user_id ON user_preferences (auth_user_id);