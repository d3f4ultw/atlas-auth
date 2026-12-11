-- Prevent a rollback from removing provisioning authority after committed history
LOCK TABLE public.owner_assignment, public.administrative_audit_events IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.owner_assignment)
        OR EXISTS (
            SELECT 1 FROM public.administrative_audit_events
            WHERE action = 'owner_provisioned' AND outcome = 'success'
        ) THEN
        RAISE EXCEPTION 'owner provisioning rollback refused: protected history exists'
            USING ERRCODE = '55000';
    END IF;
END;
$$;

DROP FUNCTION public.owner_provisioning_status(UUID);
DROP FUNCTION public.provision_owner(UUID, UUID);
DROP FUNCTION public.owner_password_hash_is_usable(TEXT);
