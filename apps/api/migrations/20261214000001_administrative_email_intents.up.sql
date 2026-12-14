ALTER TABLE public.administrative_audit_events
    DROP CONSTRAINT administrative_audit_action_check,
    ADD CONSTRAINT administrative_audit_action_check CHECK (action IN (
        'owner_provisioned', 'role_changed', 'user_suspended', 'user_disabled',
        'user_reactivated', 'sessions_revoked',
        'administrative_recovery_dispatched', 'email_verification_dispatched',
        'password_recovery_requested', 'email_verification_requested'
    ));

CREATE TABLE public.administrative_email_intents (
    operation_id UUID NOT NULL,
    target_user_id UUID NOT NULL,
    kind TEXT NOT NULL,
    recovery_token_id UUID,
    verification_token_id UUID,
    key_version SMALLINT NOT NULL,
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    message_id TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    claim_id UUID,
    lease_expires_at TIMESTAMPTZ,
    submitted_at TIMESTAMPTZ,
    token_finalized_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_error_category TEXT,
    CONSTRAINT administrative_email_intents_pkey PRIMARY KEY (operation_id),
    CONSTRAINT administrative_email_intents_operation_id_audit_fkey
        FOREIGN KEY (operation_id)
        REFERENCES public.administrative_audit_events (event_id)
        DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT administrative_email_intents_recovery_token_fkey
        FOREIGN KEY (recovery_token_id)
        REFERENCES public.password_reset_tokens (id)
        ON DELETE SET NULL,
    CONSTRAINT administrative_email_intents_verification_token_fkey
        FOREIGN KEY (verification_token_id)
        REFERENCES public.email_verification_tokens (id)
        ON DELETE SET NULL,
    CONSTRAINT administrative_email_intents_identity_check CHECK (
        operation_id <> '00000000-0000-0000-0000-000000000000'::UUID
        AND target_user_id <> '00000000-0000-0000-0000-000000000000'::UUID
    ),
    CONSTRAINT administrative_email_intents_kind_check
        CHECK (kind IN ('password_recovery', 'email_verification')),
    CONSTRAINT administrative_email_intents_token_kind_check CHECK (
        (recovery_token_id IS NULL OR kind = 'password_recovery')
        AND (verification_token_id IS NULL OR kind = 'email_verification')
        AND NOT (recovery_token_id IS NOT NULL AND verification_token_id IS NOT NULL)
    ),
    CONSTRAINT administrative_email_intents_key_version_check CHECK (key_version > 0),
    CONSTRAINT administrative_email_intents_nonce_check CHECK (octet_length(nonce) = 12),
    CONSTRAINT administrative_email_intents_ciphertext_check CHECK (octet_length(ciphertext) >= 16),
    CONSTRAINT administrative_email_intents_message_id_check CHECK (
        char_length(message_id) >= 1
        AND char_length(message_id) <= 255
        AND message_id = btrim(message_id)
    ),
    CONSTRAINT administrative_email_intents_message_id_key UNIQUE (message_id),
    CONSTRAINT administrative_email_intents_state_check CHECK (state IN (
        'pending', 'dispatching', 'retry_pending', 'submitted',
        'failed', 'dispatch_unknown', 'cancelled'
    )),
    CONSTRAINT administrative_email_intents_attempt_count_check
        CHECK (attempt_count BETWEEN 0 AND 3),
    CONSTRAINT administrative_email_intents_claim_shape_check CHECK (
        (state = 'dispatching' AND claim_id IS NOT NULL
            AND claim_id <> '00000000-0000-0000-0000-000000000000'::UUID
            AND lease_expires_at IS NOT NULL)
        OR (state <> 'dispatching' AND lease_expires_at IS NULL)
    ),
    CONSTRAINT administrative_email_intents_submission_shape_check CHECK (
        (state = 'submitted' AND claim_id IS NOT NULL AND submitted_at IS NOT NULL)
        OR (state <> 'submitted' AND submitted_at IS NULL)
    ),
    CONSTRAINT administrative_email_intents_finalization_shape_check CHECK (
        token_finalized_at IS NULL OR (state = 'submitted' AND submitted_at IS NOT NULL)
    ),
    CONSTRAINT administrative_email_intents_last_error_category_check CHECK (
        last_error_category IS NULL OR (
            char_length(last_error_category) >= 1
            AND char_length(last_error_category) <= 64
            AND last_error_category ~ '^[a-z0-9_]+$'
        )
    )
);

CREATE INDEX administrative_email_intents_claim_idx
    ON public.administrative_email_intents (next_attempt_at, created_at, operation_id)
    WHERE state IN ('pending', 'retry_pending');
CREATE INDEX administrative_email_intents_lease_idx
    ON public.administrative_email_intents (lease_expires_at, operation_id)
    WHERE state = 'dispatching';
CREATE INDEX administrative_email_intents_finalize_idx
    ON public.administrative_email_intents (submitted_at, operation_id)
    WHERE state = 'submitted' AND token_finalized_at IS NULL;
CREATE INDEX administrative_email_intents_failed_cleanup_idx
    ON public.administrative_email_intents (updated_at, operation_id)
    WHERE state = 'failed'
        AND (recovery_token_id IS NOT NULL OR verification_token_id IS NOT NULL);

CREATE FUNCTION public.initialize_administrative_email_intent()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    target_is_eligible BOOLEAN;
    token_is_valid BOOLEAN;
    now_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
    IF NEW.state <> 'pending' THEN
        RAISE EXCEPTION 'administrative email intents must start pending'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.kind = 'password_recovery' THEN
        SELECT account.status = 'active' AND account.password_hash IS NOT NULL
        INTO target_is_eligible
        FROM public.users AS account
        WHERE account.id = NEW.target_user_id
        FOR UPDATE;

        SELECT token.user_id = NEW.target_user_id
            AND token.used_at IS NULL
            AND token.expires_at > now_at
            AND EXISTS (
                SELECT 1 FROM public.password_reset_delivery_reservations AS reservation
                WHERE reservation.token_id = token.id
                    AND reservation.user_id = NEW.target_user_id
            )
        INTO token_is_valid
        FROM public.password_reset_tokens AS token
        WHERE token.id = NEW.recovery_token_id
        FOR UPDATE;
    ELSIF NEW.kind = 'email_verification' THEN
        SELECT account.status = 'active'
            AND account.password_hash IS NOT NULL
            AND account.email_verified_at IS NULL
        INTO target_is_eligible
        FROM public.users AS account
        WHERE account.id = NEW.target_user_id
        FOR UPDATE;

        SELECT token.user_id = NEW.target_user_id
            AND token.used_at IS NULL
            AND token.expires_at > now_at
            AND (token.locked_until IS NULL OR token.locked_until <= now_at)
            AND token.generation = (
                SELECT account.email_verification_generation
                FROM public.users AS account
                WHERE account.id = NEW.target_user_id
            )
        INTO token_is_valid
        FROM public.email_verification_tokens AS token
        WHERE token.id = NEW.verification_token_id
        FOR UPDATE;
    ELSE
        RAISE EXCEPTION 'unsupported administrative email intent kind'
            USING ERRCODE = '23514';
    END IF;

    IF target_is_eligible IS DISTINCT FROM TRUE OR token_is_valid IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'administrative email intent target or token is ineligible'
            USING ERRCODE = '23514';
    END IF;

    NEW.attempt_count := 0;
    NEW.next_attempt_at := now_at;
    NEW.claim_id := NULL;
    NEW.lease_expires_at := NULL;
    NEW.submitted_at := NULL;
    NEW.token_finalized_at := NULL;
    NEW.created_at := now_at;
    NEW.updated_at := now_at;
    NEW.last_error_category := NULL;
    RETURN NEW;
END;
$$;

CREATE TRIGGER administrative_email_intents_initialize
    BEFORE INSERT ON public.administrative_email_intents
    FOR EACH ROW EXECUTE FUNCTION public.initialize_administrative_email_intent();

CREATE FUNCTION public.advance_administrative_email_intent()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    now_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
    token_cleanup_only BOOLEAN;
BEGIN
    IF NEW.operation_id IS DISTINCT FROM OLD.operation_id
        OR NEW.target_user_id IS DISTINCT FROM OLD.target_user_id
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.key_version IS DISTINCT FROM OLD.key_version
        OR NEW.nonce IS DISTINCT FROM OLD.nonce
        OR NEW.ciphertext IS DISTINCT FROM OLD.ciphertext
        OR NEW.message_id IS DISTINCT FROM OLD.message_id
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR (NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            AND NEW.recovery_token_id IS NOT NULL)
        OR (NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id
            AND NEW.verification_token_id IS NOT NULL) THEN
        RAISE EXCEPTION 'administrative email intent identity and payload are immutable'
            USING ERRCODE = '23514';
    END IF;

    token_cleanup_only := NEW.state = OLD.state
        AND ((NEW.recovery_token_id IS NOT DISTINCT FROM OLD.recovery_token_id
                OR (NEW.recovery_token_id IS NULL
                    AND (OLD.state = 'failed' OR NOT EXISTS (
                        SELECT 1 FROM public.password_reset_tokens AS token
                        WHERE token.id = OLD.recovery_token_id
                    ))))
            AND (NEW.verification_token_id IS NOT DISTINCT FROM OLD.verification_token_id
                OR (NEW.verification_token_id IS NULL
                    AND (OLD.state = 'failed' OR NOT EXISTS (
                        SELECT 1 FROM public.email_verification_tokens AS token
                        WHERE token.id = OLD.verification_token_id
                    )))))
        AND (NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            OR NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id)
        AND NEW.attempt_count = OLD.attempt_count
        AND NEW.next_attempt_at = OLD.next_attempt_at
        AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id
        AND NEW.lease_expires_at IS NOT DISTINCT FROM OLD.lease_expires_at
        AND NEW.submitted_at IS NOT DISTINCT FROM OLD.submitted_at
        AND NEW.token_finalized_at IS NOT DISTINCT FROM OLD.token_finalized_at
        AND NEW.last_error_category IS NOT DISTINCT FROM OLD.last_error_category;

    IF NEW.state IS DISTINCT FROM OLD.state THEN
        IF NOT (
            (OLD.state IN ('pending', 'retry_pending') AND NEW.state IN ('dispatching', 'cancelled'))
            OR (OLD.state = 'dispatching' AND NEW.state IN (
                'retry_pending', 'submitted', 'failed', 'dispatch_unknown'
            ))
            OR (OLD.state = 'dispatch_unknown' AND NEW.state = 'submitted'
                AND OLD.last_error_category IS NOT DISTINCT FROM 'lease_expired'
                AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id)
            OR (OLD.state = 'dispatch_unknown'
                AND OLD.last_error_category IS NOT DISTINCT FROM 'lease_expired'
                AND NEW.state IN ('retry_pending', 'failed')
                AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id)
        ) THEN
            RAISE EXCEPTION 'invalid administrative email intent state transition'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NOT token_cleanup_only AND (OLD.state <> 'submitted'
        OR NEW.token_finalized_at IS NOT DISTINCT FROM OLD.token_finalized_at) THEN
        RAISE EXCEPTION 'administrative email intent update has no permitted transition'
            USING ERRCODE = '23514';
    END IF;

    IF OLD.state = 'dispatching' AND NEW.state IN (
            'retry_pending', 'submitted', 'failed', 'dispatch_unknown'
        ) AND NEW.claim_id IS DISTINCT FROM OLD.claim_id THEN
        RAISE EXCEPTION 'administrative email intent completion must preserve its claim'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'submitted' AND NEW.state = 'submitted'
        AND NEW.claim_id IS DISTINCT FROM OLD.claim_id THEN
        RAISE EXCEPTION 'administrative email intent finalization must preserve its claim'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'dispatch_unknown' AND NEW.state = 'submitted'
        AND (NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
            OR NEW.next_attempt_at IS DISTINCT FROM OLD.next_attempt_at
            OR NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            OR NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id
            OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at
            OR NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
            OR NEW.token_finalized_at IS DISTINCT FROM OLD.token_finalized_at) THEN
        RAISE EXCEPTION 'late administrative email acknowledgement cannot change intent details'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'dispatch_unknown' AND NEW.state IN ('retry_pending', 'failed')
        AND (OLD.last_error_category IS DISTINCT FROM 'lease_expired'
            OR NEW.claim_id IS DISTINCT FROM OLD.claim_id
            OR NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
            OR NEW.next_attempt_at IS DISTINCT FROM OLD.next_attempt_at
            OR NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            OR NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id
            OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at
            OR NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
            OR NEW.token_finalized_at IS DISTINCT FROM OLD.token_finalized_at
            OR (NEW.state = 'retry_pending'
                AND (OLD.attempt_count >= 3
                    OR NEW.last_error_category IS DISTINCT FROM 'smtp_transient'))
            OR (NEW.state = 'failed'
                AND NEW.last_error_category IS DISTINCT FROM 'smtp_rejected'
                AND NEW.last_error_category IS DISTINCT FROM 'attempts_exhausted')
            OR (NEW.last_error_category IS NOT DISTINCT FROM 'attempts_exhausted'
                AND OLD.attempt_count < 3)) THEN
        RAISE EXCEPTION 'late administrative email rejection cannot change intent details'
            USING ERRCODE = '23514';
    END IF;

    IF token_cleanup_only THEN
        NEW.updated_at := now_at;
        RETURN NEW;
    ELSIF NEW.state = 'dispatching' AND NEW.state IS DISTINCT FROM OLD.state THEN
        IF OLD.attempt_count >= 3 OR OLD.next_attempt_at > now_at
            OR NEW.claim_id IS NULL
            OR NEW.claim_id = '00000000-0000-0000-0000-000000000000'::UUID
            OR NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id THEN
            RAISE EXCEPTION 'administrative email intent is not claimable'
                USING ERRCODE = '23514';
        END IF;
        NEW.attempt_count := OLD.attempt_count + 1;
        NEW.lease_expires_at := now_at + INTERVAL '120 seconds';
        NEW.submitted_at := NULL;
        NEW.token_finalized_at := NULL;
        NEW.last_error_category := NULL;
    ELSIF NEW.state = 'retry_pending' THEN
        IF (OLD.state <> 'dispatching'
                AND NOT (OLD.state = 'dispatch_unknown'
                    AND OLD.last_error_category IS NOT DISTINCT FROM 'lease_expired'
                    AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id))
            OR OLD.attempt_count >= 3 THEN
            RAISE EXCEPTION 'administrative email intent retry limit reached'
                USING ERRCODE = '23514';
        END IF;
        NEW.lease_expires_at := NULL;
        NEW.next_attempt_at := now_at + CASE OLD.attempt_count
            WHEN 1 THEN INTERVAL '30 seconds'
            WHEN 2 THEN INTERVAL '120 seconds'
            ELSE INTERVAL '0 seconds'
        END;
    ELSIF NEW.state = 'submitted' AND OLD.state = 'dispatching' THEN
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := now_at;
        NEW.token_finalized_at := NULL;
    ELSIF NEW.state = 'submitted' AND OLD.state = 'dispatch_unknown' THEN
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := now_at;
        NEW.token_finalized_at := NULL;
        NEW.last_error_category := NULL;
    ELSIF NEW.state = 'submitted' AND OLD.state = 'submitted' THEN
        IF OLD.token_finalized_at IS NOT NULL OR NEW.token_finalized_at IS NULL THEN
            RAISE EXCEPTION 'administrative email token finalization is already complete'
                USING ERRCODE = '23514';
        END IF;
        NEW.claim_id := OLD.claim_id;
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := OLD.submitted_at;
        NEW.token_finalized_at := now_at;
    ELSE
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := NULL;
        NEW.token_finalized_at := NULL;
        IF NEW.state = 'cancelled' THEN
            NEW.claim_id := NULL;
        END IF;
    END IF;

    NEW.updated_at := now_at;
    RETURN NEW;
END;
$$;

CREATE TRIGGER administrative_email_intents_advance
    BEFORE UPDATE ON public.administrative_email_intents
    FOR EACH ROW EXECUTE FUNCTION public.advance_administrative_email_intent();

REVOKE ALL ON TABLE public.administrative_email_intents
    FROM PUBLIC, atlas_auth_dev, atlas_auth_provisioner;
GRANT SELECT, INSERT ON TABLE public.administrative_email_intents TO atlas_auth_dev;
GRANT UPDATE (
    state, claim_id, recovery_token_id, verification_token_id,
    token_finalized_at, last_error_category
)
    ON TABLE public.administrative_email_intents TO atlas_auth_dev;
REVOKE ALL ON FUNCTION public.initialize_administrative_email_intent() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.advance_administrative_email_intent() FROM PUBLIC;
