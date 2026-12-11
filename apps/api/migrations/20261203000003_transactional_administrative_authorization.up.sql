-- Preserve unknown historical roles while requiring a role on new user events
ALTER TABLE public.administrative_audit_events
    ADD COLUMN actor_effective_role TEXT,
    ADD COLUMN before_status TEXT,
    ADD COLUMN after_status TEXT,
    ADD COLUMN target_session_id UUID,
    ADD COLUMN before_session_state TEXT,
    ADD COLUMN after_session_state TEXT,
    DROP CONSTRAINT administrative_audit_action_check,
    ADD CONSTRAINT administrative_audit_action_check CHECK (action IN (
        'owner_provisioned', 'role_changed', 'user_suspended', 'user_disabled',
        'user_reactivated', 'sessions_revoked',
        'administrative_recovery_dispatched', 'email_verification_dispatched'
    )),
    ADD CONSTRAINT administrative_audit_before_status_check CHECK (before_status IN (
        'active', 'pending_verification', 'disabled', 'locked', 'suspended'
    )),
    ADD CONSTRAINT administrative_audit_after_status_check CHECK (after_status IN (
        'active', 'pending_verification', 'disabled', 'locked', 'suspended'
    )),
    ADD CONSTRAINT administrative_audit_target_session_id_check CHECK (
        target_session_id <> '00000000-0000-0000-0000-000000000000'::UUID
    ),
    ADD CONSTRAINT administrative_audit_before_session_state_check
        CHECK (before_session_state IN ('live', 'revoked')),
    ADD CONSTRAINT administrative_audit_after_session_state_check
        CHECK (after_session_state IN ('live', 'revoked'));

ALTER TABLE public.administrative_audit_events
    ADD CONSTRAINT administrative_audit_actor_role_shape_check CHECK (
        (actor_kind = 'user' AND actor_effective_role IS NOT NULL
            AND actor_effective_role IN ('user', 'support', 'admin', 'owner'))
        OR (actor_kind = 'private_provisioner' AND actor_effective_role IS NULL)
    ) NOT VALID,
    ADD CONSTRAINT administrative_audit_success_actor_check CHECK (
        outcome <> 'success' OR action = 'owner_provisioned'
        OR (actor_kind = 'user' AND actor_user_id IS NOT NULL
            AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::UUID
            AND actor_session_id IS NOT NULL
            AND actor_session_id <> '00000000-0000-0000-0000-000000000000'::UUID)
    ) NOT VALID;

-- New success events carry the relevant transition without inventing history
ALTER TABLE public.administrative_audit_events
    ADD CONSTRAINT administrative_audit_effect_shape_check CHECK (
        outcome <> 'success' OR CASE action
            WHEN 'user_suspended' THEN
                before_status IS NOT NULL AND before_status = 'active'
                AND after_status IS NOT NULL AND after_status = 'suspended'
                AND target_session_id IS NULL
                AND before_session_state IS NULL AND after_session_state IS NULL
            WHEN 'user_disabled' THEN
                before_status IS NOT NULL AND before_status = 'active'
                AND after_status IS NOT NULL AND after_status = 'disabled'
                AND target_session_id IS NULL
                AND before_session_state IS NULL AND after_session_state IS NULL
            WHEN 'user_reactivated' THEN
                before_status IS NOT NULL AND before_status IN ('disabled', 'suspended')
                AND after_status IS NOT NULL AND after_status = 'active'
                AND target_session_id IS NULL
                AND before_session_state IS NULL AND after_session_state IS NULL
            WHEN 'sessions_revoked' THEN
                target_session_id IS NOT NULL
                AND before_session_state IS NOT NULL AND before_session_state = 'live'
                AND after_session_state IS NOT NULL AND after_session_state = 'revoked'
                AND before_status IS NULL AND after_status IS NULL
            ELSE before_status IS NULL AND after_status IS NULL
                AND target_session_id IS NULL
                AND before_session_state IS NULL AND after_session_state IS NULL
        END
    ) NOT VALID;

-- Keep administrative Google confirmation separate from personal grants
ALTER TABLE public.sensitive_oidc_reauth_transactions
    DROP CONSTRAINT sensitive_oidc_reauth_transactions_action_check,
    ADD COLUMN administrative_target_user_id UUID,
    ADD COLUMN administrative_action TEXT,
    ADD COLUMN administrative_parameters_digest BYTEA,
    ADD COLUMN administrative_target_state_digest BYTEA,
    ADD COLUMN administrative_security_epoch BIGINT,
    ADD CONSTRAINT sensitive_oidc_reauth_transactions_action_check
        CHECK (action IN ('access_two_factor_management', 'administrative_action')),
    ADD CONSTRAINT sensitive_oidc_administrative_binding_check CHECK (
        (action = 'access_two_factor_management'
            AND administrative_target_user_id IS NULL
            AND administrative_action IS NULL
            AND administrative_parameters_digest IS NULL
            AND administrative_target_state_digest IS NULL
            AND administrative_security_epoch IS NULL)
        OR (action = 'administrative_action'
            AND administrative_target_user_id IS NOT NULL
            AND administrative_target_user_id <> '00000000-0000-0000-0000-000000000000'::UUID
            AND administrative_action IS NOT NULL
            AND administrative_action IN (
                'suspend_account', 'disable_account', 'reactivate_account', 'revoke_session',
                'send_password_recovery_email', 'resend_email_verification', 'change_role'
            )
            AND administrative_parameters_digest IS NOT NULL
            AND octet_length(administrative_parameters_digest) = 32
            AND administrative_target_state_digest IS NOT NULL
            AND octet_length(administrative_target_state_digest) = 32
            AND administrative_security_epoch IS NOT NULL
            AND administrative_security_epoch >= 0)
    );

-- The opaque secret is stored only as a digest and never as audit metadata
CREATE TABLE public.administrative_action_proofs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    secret_hash TEXT NOT NULL UNIQUE,
    actor_user_id UUID NOT NULL,
    actor_session_id UUID NOT NULL,
    target_user_id UUID NOT NULL,
    action TEXT NOT NULL,
    parameters_digest BYTEA NOT NULL,
    target_state_digest BYTEA NOT NULL,
    administrative_security_epoch BIGINT NOT NULL,
    primary_verified_at TIMESTAMPTZ NOT NULL,
    totp_verified_at TIMESTAMPTZ NOT NULL,
    confirmed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CONSTRAINT administrative_action_proofs_secret_hash_check
        CHECK (secret_hash COLLATE "C" ~ '^[0-9a-f]{64}$'),
    CONSTRAINT administrative_action_proofs_identity_check CHECK (
        actor_user_id <> '00000000-0000-0000-0000-000000000000'::UUID
        AND actor_session_id <> '00000000-0000-0000-0000-000000000000'::UUID
        AND target_user_id <> '00000000-0000-0000-0000-000000000000'::UUID
    ),
    CONSTRAINT administrative_action_proofs_action_check CHECK (action IN (
        'suspend_account', 'disable_account', 'reactivate_account', 'revoke_session',
        'send_password_recovery_email', 'resend_email_verification', 'change_role'
    )),
    CONSTRAINT administrative_action_proofs_digest_check CHECK (
        octet_length(parameters_digest) = 32 AND octet_length(target_state_digest) = 32
    ),
    CONSTRAINT administrative_action_proofs_epoch_check
        CHECK (administrative_security_epoch >= 0),
    CONSTRAINT administrative_action_proofs_time_check CHECK (
        primary_verified_at <= totp_verified_at
        AND totp_verified_at <= confirmed_at
        AND expires_at = confirmed_at + INTERVAL '5 minutes'
        AND (consumed_at IS NULL OR (consumed_at >= confirmed_at AND consumed_at < expires_at))
    )
);

-- Reject inherited default grants outside the proof owner and intended runtime
REVOKE ALL ON TABLE public.administrative_action_proofs
    FROM PUBLIC, atlas_auth_dev, atlas_auth_provisioner;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS proof_table
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(proof_table.relacl, pg_catalog.acldefault('r', proof_table.relowner))
        ) AS privilege
        WHERE proof_table.oid = 'public.administrative_action_proofs'::pg_catalog.regclass
            AND privilege.grantee <> proof_table.relowner
    ) THEN
        RAISE EXCEPTION 'unexpected administrative action proof grant' USING ERRCODE = '42501';
    END IF;
END;
$$;

GRANT SELECT, INSERT ON TABLE public.administrative_action_proofs TO atlas_auth_dev;
GRANT UPDATE (consumed_at) ON TABLE public.administrative_action_proofs TO atlas_auth_dev;
