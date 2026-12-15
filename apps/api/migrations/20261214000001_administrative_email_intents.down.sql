LOCK TABLE public.administrative_email_intents,
    public.administrative_audit_events IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.administrative_email_intents)
        OR EXISTS (
            SELECT 1 FROM public.administrative_audit_events
            WHERE action IN ('password_recovery_requested', 'email_verification_requested')
        ) THEN
        RAISE EXCEPTION 'administrative email rollback would discard durable intent or audit history'
            USING ERRCODE = '55000';
    END IF;
END;
$$;

DROP TABLE public.administrative_email_intents;
DROP FUNCTION public.advance_administrative_email_intent();
DROP FUNCTION public.initialize_administrative_email_intent();

ALTER TABLE public.administrative_audit_events
    DROP CONSTRAINT administrative_audit_action_check,
    ADD CONSTRAINT administrative_audit_action_check CHECK (action IN (
        'owner_provisioned', 'role_changed', 'user_suspended', 'user_disabled',
        'user_reactivated', 'sessions_revoked',
        'administrative_recovery_dispatched', 'email_verification_dispatched'
    ));
