-- Serialize the evidence check with every role, assignment and audit writer
LOCK TABLE public.users, public.owner_assignment,
    public.administrative_audit_events IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.owner_assignment)
        OR EXISTS (SELECT 1 FROM public.administrative_audit_events)
        OR EXISTS (SELECT 1 FROM public.users WHERE role <> 'user') THEN
        RAISE EXCEPTION 'RBAC rollback refused: assignments or audit history exist'
            USING ERRCODE = '55000';
    END IF;
END;
$$;

DROP TRIGGER users_protect_owner_identity ON public.users;
DROP FUNCTION public.protect_owner_user_identity();
DROP TABLE public.owner_assignment;
DROP TABLE public.administrative_audit_events;
DROP FUNCTION public.validate_owner_assignment();
DROP FUNCTION public.reject_protected_rbac_history_change();
DROP FUNCTION public.set_administrative_audit_origin();
ALTER TABLE public.users DROP CONSTRAINT users_role_check, DROP COLUMN role;
