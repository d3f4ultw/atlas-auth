CREATE FUNCTION public.guard_administrative_operation_lifecycle_transition()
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

CREATE TRIGGER administrative_operation_lifecycle_transition_guard
    BEFORE UPDATE OR DELETE ON public.administrative_operation_lifecycle
    FOR EACH ROW EXECUTE FUNCTION public.guard_administrative_operation_lifecycle_transition();

CREATE TRIGGER administrative_operation_lifecycle_truncate_guard
    BEFORE TRUNCATE ON public.administrative_operation_lifecycle
    FOR EACH STATEMENT EXECUTE FUNCTION public.guard_administrative_operation_lifecycle_transition();

GRANT UPDATE (status, terminal_at)
    ON TABLE public.administrative_operation_lifecycle TO atlas_auth_dev;

REVOKE ALL ON FUNCTION public.guard_administrative_operation_lifecycle_transition()
    FROM PUBLIC, atlas_auth_dev, atlas_auth_provisioner;

DO $$
DECLARE
    lifecycle_table OID;
BEGIN
    lifecycle_table := 'public.administrative_operation_lifecycle'::pg_catalog.regclass;

    IF pg_catalog.has_table_privilege(
        'atlas_auth_dev', lifecycle_table, 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'unexpected table-level lifecycle update grant'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_attribute AS attribute_row
        WHERE attribute_row.attrelid = lifecycle_table
            AND attribute_row.attnum > 0
            AND NOT attribute_row.attisdropped
            AND attribute_row.attname NOT IN ('status', 'terminal_at')
            AND pg_catalog.has_column_privilege(
                'atlas_auth_dev', lifecycle_table, attribute_row.attname, 'UPDATE'
            )
    ) THEN
        RAISE EXCEPTION 'unexpected lifecycle column update grant'
            USING ERRCODE = '42501';
    END IF;

    IF NOT pg_catalog.has_column_privilege(
        'atlas_auth_dev', lifecycle_table, 'status', 'UPDATE'
    ) OR NOT pg_catalog.has_column_privilege(
        'atlas_auth_dev', lifecycle_table, 'terminal_at', 'UPDATE'
    ) THEN
        RAISE EXCEPTION 'lifecycle terminal update grant is unavailable'
            USING ERRCODE = '42501';
    END IF;
END;
$$;
