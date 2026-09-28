CREATE TABLE registration_work (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind TEXT NOT NULL CHECK (kind IN ('register', 'resend')),
    work_state TEXT NOT NULL DEFAULT 'pending'
        CHECK (work_state IN ('pending', 'processing', 'retry', 'done', 'dead')),
    continuation_state TEXT NOT NULL DEFAULT 'queued'
        CHECK (continuation_state IN ('queued', 'real', 'neutral', 'expired')),
    continuation_hash TEXT UNIQUE,
    parent_continuation_hash TEXT,
    proof_hash TEXT NOT NULL,
    proof_attempts INTEGER NOT NULL DEFAULT 0 CHECK (proof_attempts >= 0),
    proof_locked_until TIMESTAMPTZ,
    email TEXT,
    password_hash TEXT,
    first_name TEXT,
    last_name TEXT,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    challenge_id UUID REFERENCES auth_challenges(id) ON DELETE SET NULL,
    token_id UUID REFERENCES email_verification_tokens(id) ON DELETE SET NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_expires_at TIMESTAMPTZ,
    last_error_category TEXT,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '24 hours'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    CHECK ((kind = 'register' AND continuation_hash IS NOT NULL)
        OR (kind = 'resend' AND parent_continuation_hash IS NOT NULL))
);

CREATE INDEX registration_work_claim_idx
    ON registration_work (available_at, created_at)
    WHERE work_state IN ('pending', 'retry', 'processing');
CREATE INDEX registration_work_parent_idx
    ON registration_work (parent_continuation_hash, created_at DESC)
    WHERE kind = 'resend';
CREATE INDEX registration_work_expiry_idx
    ON registration_work (expires_at)
    WHERE work_state IN ('done', 'dead');

CREATE TABLE email_outbox (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dedupe_key TEXT NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_id UUID NOT NULL REFERENCES email_verification_tokens(id) ON DELETE CASCADE,
    challenge_id UUID NOT NULL REFERENCES auth_challenges(id) ON DELETE CASCADE,
    key_version SMALLINT NOT NULL CHECK (key_version > 0),
    payload_nonce BYTEA NOT NULL,
    payload_ciphertext BYTEA NOT NULL,
    message_id TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'processing', 'retry', 'sent', 'dead')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    lease_expires_at TIMESTAMPTZ,
    last_error_category TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at TIMESTAMPTZ
);

CREATE INDEX email_outbox_claim_idx
    ON email_outbox (available_at, created_at)
    WHERE state IN ('pending', 'retry', 'processing');
