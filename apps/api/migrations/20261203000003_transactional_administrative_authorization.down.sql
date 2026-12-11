-- Serialize the evidence check before removing the authorization foundation
LOCK TABLE public.administrative_audit_events,
    public.sensitive_oidc_reauth_transactions,
    public.administrative_action_proofs IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.administrative_action_proofs)
        OR EXISTS (
            SELECT 1 FROM public.administrative_audit_events
            WHERE actor_effective_role IS NOT NULL
                OR before_status IS NOT NULL OR after_status IS NOT NULL
                OR target_session_id IS NOT NULL
                OR before_session_state IS NOT NULL OR after_session_state IS NOT NULL
                OR action = 'user_disabled'
        )
        OR EXISTS (
            SELECT 1 FROM public.sensitive_oidc_reauth_transactions
            WHERE action = 'administrative_action'
        ) THEN
        RAISE EXCEPTION 'administrative authorization rollback would discard evidence'
            USING ERRCODE = '55000';
    END IF;
END;
$$;

DROP TABLE public.administrative_action_proofs;

ALTER TABLE public.sensitive_oidc_reauth_transactions
    DROP CONSTRAINT sensitive_oidc_administrative_binding_check,
    DROP CONSTRAINT sensitive_oidc_reauth_transactions_action_check,
    DROP COLUMN administrative_security_epoch,
    DROP COLUMN administrative_target_state_digest,
    DROP COLUMN administrative_parameters_digest,
    DROP COLUMN administrative_action,
    DROP COLUMN administrative_target_user_id,
    ADD CONSTRAINT sensitive_oidc_reauth_transactions_action_check
        CHECK (action = 'access_two_factor_management');

ALTER TABLE public.administrative_audit_events
    DROP CONSTRAINT administrative_audit_effect_shape_check,
    DROP CONSTRAINT administrative_audit_actor_role_shape_check,
    DROP CONSTRAINT administrative_audit_success_actor_check,
    DROP CONSTRAINT administrative_audit_before_status_check,
    DROP CONSTRAINT administrative_audit_after_status_check,
    DROP CONSTRAINT administrative_audit_target_session_id_check,
    DROP CONSTRAINT administrative_audit_before_session_state_check,
    DROP CONSTRAINT administrative_audit_after_session_state_check,
    DROP CONSTRAINT administrative_audit_action_check,
    DROP COLUMN actor_effective_role,
    DROP COLUMN before_status,
    DROP COLUMN after_status,
    DROP COLUMN target_session_id,
    DROP COLUMN before_session_state,
    DROP COLUMN after_session_state,
    ADD CONSTRAINT administrative_audit_action_check CHECK (action IN (
        'owner_provisioned', 'role_changed', 'user_suspended',
        'user_reactivated', 'sessions_revoked',
        'administrative_recovery_dispatched', 'email_verification_dispatched'
    ));
