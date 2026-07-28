CREATE TABLE IF NOT EXISTS app_user_profiles (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    auth_user_id    UUID        NOT NULL UNIQUE,
    display_name    TEXT        NULL,
    avatar_url      TEXT        NULL,
    bio             TEXT        NULL,
    onboarding_completed BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_app_user_profiles_auth_user_id ON app_user_profiles (auth_user_id);