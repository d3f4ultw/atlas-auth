LOCK TABLE public.administrative_operation_lifecycle IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.administrative_operation_lifecycle
        WHERE status = 'prepared'
    ) THEN
        RAISE EXCEPTION 'cannot remove lifecycle transitions while registrations remain open'
            USING ERRCODE = '55000';
    END IF;
END;
$$;

DROP TRIGGER administrative_operation_lifecycle_transition_guard
    ON public.administrative_operation_lifecycle;
DROP TRIGGER administrative_operation_lifecycle_truncate_guard
    ON public.administrative_operation_lifecycle;

REVOKE UPDATE (status, terminal_at)
    ON TABLE public.administrative_operation_lifecycle FROM atlas_auth_dev;

DROP FUNCTION public.guard_administrative_operation_lifecycle_transition();
