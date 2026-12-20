-- Retain opted-in operation registrations independently of user or session cleanup
CREATE TABLE public.administrative_operation_lifecycle (
    operation_id UUID PRIMARY KEY,
    actor_user_id UUID NOT NULL,
    actor_session_id UUID NOT NULL,
    administrative_security_epoch BIGINT NOT NULL,
    target_user_id UUID NOT NULL,
    action TEXT NOT NULL,
    intent_fingerprint BYTEA NOT NULL,
    status TEXT NOT NULL DEFAULT 'prepared',
    registered_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL
        DEFAULT (statement_timestamp() + INTERVAL '5 minutes'),
    terminal_at TIMESTAMPTZ,
    CONSTRAINT administrative_operation_lifecycle_identity_check CHECK (
        operation_id <> '00000000-0000-0000-0000-000000000000'::UUID
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::UUID
        AND actor_session_id <> '00000000-0000-0000-0000-000000000000'::UUID
        AND target_user_id <> '00000000-0000-0000-0000-000000000000'::UUID
        AND actor_user_id <> target_user_id
    ),
    CONSTRAINT administrative_operation_lifecycle_epoch_check
        CHECK (administrative_security_epoch >= 0),
    CONSTRAINT administrative_operation_lifecycle_action_check CHECK (action IN (
        'suspend_account', 'disable_account', 'reactivate_account', 'revoke_session',
        'send_password_recovery_email', 'resend_email_verification', 'change_role'
    )),
    CONSTRAINT administrative_operation_lifecycle_fingerprint_check
        CHECK (octet_length(intent_fingerprint) = 32),
    CONSTRAINT administrative_operation_lifecycle_status_check
        CHECK (status IN ('prepared', 'committed', 'not_executed')),
    CONSTRAINT administrative_operation_lifecycle_deadline_check CHECK (
        registered_at < expires_at
        AND expires_at = registered_at + INTERVAL '5 minutes'
    ),
    CONSTRAINT administrative_operation_lifecycle_terminal_shape_check CHECK (
        (status = 'prepared' AND terminal_at IS NULL)
        OR (status = 'committed' AND terminal_at IS NOT NULL
            AND terminal_at >= registered_at AND terminal_at <= expires_at)
        OR (status = 'not_executed' AND terminal_at IS NOT NULL
            AND terminal_at >= expires_at)
    )
);

CREATE INDEX administrative_operation_lifecycle_actor_target_open_idx
    ON public.administrative_operation_lifecycle
        (actor_user_id, target_user_id, expires_at)
    WHERE status = 'prepared';
CREATE INDEX administrative_operation_lifecycle_actor_open_idx
    ON public.administrative_operation_lifecycle (actor_user_id, expires_at)
    WHERE status = 'prepared';
CREATE INDEX administrative_operation_lifecycle_actor_session_page_idx
    ON public.administrative_operation_lifecycle
        (actor_user_id, actor_session_id, registered_at, operation_id);

-- Keep runtime registration limited to caller bindings and leave state and time database-owned
REVOKE ALL ON TABLE public.administrative_operation_lifecycle
    FROM PUBLIC, atlas_auth_dev, atlas_auth_provisioner;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_class AS lifecycle_table
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(lifecycle_table.relacl, pg_catalog.acldefault('r', lifecycle_table.relowner))
        ) AS privilege
        WHERE lifecycle_table.oid =
            'public.administrative_operation_lifecycle'::pg_catalog.regclass
            AND privilege.grantee <> lifecycle_table.relowner
    ) THEN
        RAISE EXCEPTION 'unexpected administrative operation lifecycle grant'
            USING ERRCODE = '42501';
    END IF;
END;
$$;

GRANT SELECT ON TABLE public.administrative_operation_lifecycle TO atlas_auth_dev;
GRANT INSERT (
    operation_id, actor_user_id, actor_session_id, administrative_security_epoch,
    target_user_id, action, intent_fingerprint
) ON TABLE public.administrative_operation_lifecycle TO atlas_auth_dev;
