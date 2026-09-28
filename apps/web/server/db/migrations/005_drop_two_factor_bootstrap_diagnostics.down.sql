CREATE TABLE IF NOT EXISTS two_factor_bootstrap_diagnostics (
    correlation_id UUID PRIMARY KEY,
    route TEXT NOT NULL CHECK (route = '/profile/authentication/two-factor'),
    captured_at_client TIMESTAMPTZ NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '24 hours')
);

CREATE INDEX IF NOT EXISTS two_factor_bootstrap_diagnostics_created_at_idx
    ON two_factor_bootstrap_diagnostics (created_at DESC);
