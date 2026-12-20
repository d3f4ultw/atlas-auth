LOCK TABLE public.administrative_operation_lifecycle IN ACCESS EXCLUSIVE MODE;

REVOKE EXECUTE ON FUNCTION public.prune_unrecoverable_administrative_operations(UUID, UUID)
    FROM atlas_auth_dev;
DROP FUNCTION public.prune_unrecoverable_administrative_operations(UUID, UUID);

CREATE OR REPLACE FUNCTION public.guard_administrative_operation_lifecycle_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    transition_time TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'administrative operation lifecycle registrations are retained'
            USING ERRCODE = '42501';
    END IF;

    IF ROW(
        NEW.operation_id, NEW.actor_user_id, NEW.actor_session_id,
        NEW.administrative_security_epoch, NEW.target_user_id, NEW.action,
        NEW.intent_fingerprint, NEW.registered_at, NEW.expires_at
    ) IS DISTINCT FROM ROW(
        OLD.operation_id, OLD.actor_user_id, OLD.actor_session_id,
        OLD.administrative_security_epoch, OLD.target_user_id, OLD.action,
        OLD.intent_fingerprint, OLD.registered_at, OLD.expires_at
    ) THEN
        RAISE EXCEPTION 'administrative operation lifecycle registration is immutable'
            USING ERRCODE = '42501';
    END IF;

    IF OLD.status <> 'prepared'
        OR NEW.status NOT IN ('committed', 'not_executed') THEN
        RAISE EXCEPTION 'administrative operation lifecycle terminal state is immutable'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.status = 'committed' THEN
        IF NEW.terminal_at IS NULL
            OR NEW.terminal_at < OLD.registered_at
            OR NEW.terminal_at >= OLD.expires_at
            OR NEW.terminal_at > transition_time
            OR transition_time >= OLD.expires_at THEN
            RAISE EXCEPTION 'administrative operation commit is outside its deadline'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NEW.status = 'not_executed' THEN
        IF NEW.terminal_at IS NULL
            OR NEW.terminal_at < OLD.expires_at
            OR NEW.terminal_at > transition_time
            OR transition_time < OLD.expires_at THEN
            RAISE EXCEPTION 'administrative operation expiry is not established'
                USING ERRCODE = '23514';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP INDEX public.administrative_operation_lifecycle_actor_terminal_idx;
DROP INDEX public.administrative_operation_lifecycle_actor_session_terminal_idx;
DROP INDEX public.administrative_operation_lifecycle_actor_session_prepared_idx;
