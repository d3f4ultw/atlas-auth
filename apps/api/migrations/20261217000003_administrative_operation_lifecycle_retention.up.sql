CREATE INDEX administrative_operation_lifecycle_actor_session_prepared_idx
    ON public.administrative_operation_lifecycle
        (actor_user_id, actor_session_id, registered_at, operation_id)
    WHERE status = 'prepared';

CREATE INDEX administrative_operation_lifecycle_actor_session_terminal_idx
    ON public.administrative_operation_lifecycle
        (actor_user_id, actor_session_id, terminal_at DESC, operation_id DESC)
    WHERE status IN ('committed', 'not_executed');

CREATE INDEX administrative_operation_lifecycle_actor_terminal_idx
    ON public.administrative_operation_lifecycle
        (actor_user_id, terminal_at, operation_id)
    WHERE status IN ('committed', 'not_executed');

CREATE OR REPLACE FUNCTION public.guard_administrative_operation_lifecycle_transition()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    transition_time TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'administrative operation lifecycle registrations are retained'
            USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'DELETE' THEN
        IF OLD.status NOT IN ('committed', 'not_executed') THEN
            RAISE EXCEPTION 'unresolved administrative operation lifecycle registrations are retained'
                USING ERRCODE = '42501';
        END IF;

        IF EXISTS (
            SELECT 1
            FROM public.sessions AS session_row
            WHERE session_row.id = OLD.actor_session_id
              AND session_row.user_id = OLD.actor_user_id
              AND session_row.revoked_at IS NULL
        ) THEN
            RAISE EXCEPTION 'recoverable administrative operation lifecycle registrations are retained'
                USING ERRCODE = '42501';
        END IF;

        RETURN OLD;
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

CREATE OR REPLACE FUNCTION public.prune_unrecoverable_administrative_operations(
    requested_actor_user_id UUID,
    current_actor_session_id UUID
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    actor_lock UUID;
    current_session_lock UUID;
    changed_sessions BIGINT := 0;
    deleted_lifecycle BIGINT := 0;
    candidate_operation_ids UUID[] := ARRAY[]::UUID[];
BEGIN
    IF requested_actor_user_id IS NULL
        OR requested_actor_user_id = '00000000-0000-0000-0000-000000000000'::UUID
        OR current_actor_session_id IS NULL
        OR current_actor_session_id = '00000000-0000-0000-0000-000000000000'::UUID THEN
        RAISE EXCEPTION 'administrative operation retention scope is invalid'
            USING ERRCODE = '22023';
    END IF;

    SELECT user_row.id
    INTO actor_lock
    FROM public.users AS user_row
    WHERE user_row.id = requested_actor_user_id
    FOR UPDATE;

    IF actor_lock IS NULL THEN
        RAISE EXCEPTION 'administrative operation retention actor is unavailable'
            USING ERRCODE = '42501';
    END IF;

    SELECT session_row.id
    INTO current_session_lock
    FROM public.sessions AS session_row
    WHERE session_row.id = current_actor_session_id
      AND session_row.user_id = requested_actor_user_id
      AND session_row.revoked_at IS NULL
      AND session_row.expires_at > pg_catalog.clock_timestamp()
    FOR UPDATE;

    IF current_session_lock IS NULL THEN
        RAISE EXCEPTION 'administrative operation retention session is unavailable'
            USING ERRCODE = '42501';
    END IF;

    -- Expiry is persisted as revocation so a later database clock adjustment cannot
    -- make an exact session with recoverable operations valid again
    WITH sampled_time AS MATERIALIZED (
        SELECT pg_catalog.clock_timestamp() AS at
    ), expired_sessions AS MATERIALIZED (
        SELECT session_row.id, sampled_time.at
        FROM public.sessions AS session_row
        CROSS JOIN sampled_time
        WHERE session_row.user_id = requested_actor_user_id
          AND session_row.id <> current_actor_session_id
          AND session_row.revoked_at IS NULL
          AND session_row.expires_at <= sampled_time.at
          AND EXISTS (
              SELECT 1
              FROM public.administrative_operation_lifecycle AS lifecycle
              WHERE lifecycle.actor_user_id = requested_actor_user_id
                AND lifecycle.actor_session_id = session_row.id
          )
        ORDER BY session_row.id
        LIMIT 128
        FOR UPDATE OF session_row SKIP LOCKED
    )
    UPDATE public.sessions AS session_row
    SET revoked_at = expired_sessions.at
    FROM expired_sessions
    WHERE session_row.id = expired_sessions.id
      AND session_row.revoked_at IS NULL;

    GET DIAGNOSTICS changed_sessions = ROW_COUNT;

    SELECT COALESCE(
        pg_catalog.array_agg(candidate.operation_id),
        ARRAY[]::UUID[]
    )
    INTO candidate_operation_ids
    FROM (
        SELECT lifecycle.operation_id
        FROM public.administrative_operation_lifecycle AS lifecycle
        WHERE lifecycle.actor_user_id = requested_actor_user_id
          AND (
              lifecycle.status IN ('committed', 'not_executed')
              OR (
                  lifecycle.status = 'prepared'
                  AND lifecycle.expires_at <= pg_catalog.clock_timestamp()
              )
          )
          AND NOT EXISTS (
              SELECT 1
              FROM public.sessions AS session_row
              WHERE session_row.id = lifecycle.actor_session_id
                AND session_row.user_id = lifecycle.actor_user_id
                AND session_row.revoked_at IS NULL
          )
        ORDER BY COALESCE(lifecycle.terminal_at, lifecycle.expires_at),
                 lifecycle.operation_id
        LIMIT 128
    ) AS candidate;

    -- Terminalize only expired work whose exact session is durably unavailable
    WITH sampled_time AS MATERIALIZED (
        SELECT pg_catalog.clock_timestamp() AS at
    ), expired_operations AS MATERIALIZED (
        SELECT lifecycle.operation_id, sampled_time.at
        FROM public.administrative_operation_lifecycle AS lifecycle
        CROSS JOIN sampled_time
        WHERE lifecycle.operation_id = ANY(candidate_operation_ids)
          AND lifecycle.actor_user_id = requested_actor_user_id
          AND lifecycle.status = 'prepared'
          AND lifecycle.expires_at <= sampled_time.at
          AND NOT EXISTS (
              SELECT 1
              FROM public.sessions AS session_row
              WHERE session_row.id = lifecycle.actor_session_id
                AND session_row.user_id = lifecycle.actor_user_id
                AND session_row.revoked_at IS NULL
          )
        ORDER BY lifecycle.expires_at, lifecycle.operation_id
        FOR UPDATE OF lifecycle SKIP LOCKED
    )
    UPDATE public.administrative_operation_lifecycle AS lifecycle
    SET status = 'not_executed', terminal_at = expired_operations.at
    FROM expired_operations
    WHERE lifecycle.operation_id = expired_operations.operation_id
      AND lifecycle.status = 'prepared'
      AND lifecycle.expires_at <= expired_operations.at;

    -- Only terminal records with an absent or durably revoked exact session can be retired
    WITH unavailable_terminal_rows AS MATERIALIZED (
        SELECT lifecycle.operation_id
        FROM public.administrative_operation_lifecycle AS lifecycle
        WHERE lifecycle.operation_id = ANY(candidate_operation_ids)
          AND lifecycle.actor_user_id = requested_actor_user_id
          AND lifecycle.status IN ('committed', 'not_executed')
          AND NOT EXISTS (
              SELECT 1
              FROM public.sessions AS session_row
              WHERE session_row.id = lifecycle.actor_session_id
                AND session_row.user_id = lifecycle.actor_user_id
                AND session_row.revoked_at IS NULL
          )
        ORDER BY lifecycle.terminal_at, lifecycle.operation_id
        FOR UPDATE OF lifecycle SKIP LOCKED
    )
    DELETE FROM public.administrative_operation_lifecycle AS lifecycle
    USING unavailable_terminal_rows
    WHERE lifecycle.operation_id = unavailable_terminal_rows.operation_id
      AND lifecycle.status IN ('committed', 'not_executed');

    GET DIAGNOSTICS deleted_lifecycle = ROW_COUNT;

    IF NOT EXISTS (
        SELECT 1
        FROM public.sessions AS session_row
        WHERE session_row.id = current_actor_session_id
          AND session_row.user_id = requested_actor_user_id
          AND session_row.revoked_at IS NULL
          AND session_row.expires_at > pg_catalog.clock_timestamp()
    ) THEN
        RAISE EXCEPTION 'administrative operation retention session expired during maintenance'
            USING ERRCODE = '42501';
    END IF;

    RETURN deleted_lifecycle + changed_sessions;
END;
$$;

REVOKE ALL ON FUNCTION public.prune_unrecoverable_administrative_operations(UUID, UUID)
    FROM PUBLIC, atlas_auth_dev, atlas_auth_provisioner;
GRANT EXECUTE ON FUNCTION public.prune_unrecoverable_administrative_operations(UUID, UUID)
    TO atlas_auth_dev;

DO $$
DECLARE
    lifecycle_table OID;
BEGIN
    lifecycle_table := 'public.administrative_operation_lifecycle'::pg_catalog.regclass;

    IF pg_catalog.has_table_privilege('atlas_auth_dev', lifecycle_table, 'DELETE') THEN
        RAISE EXCEPTION 'runtime role must not have direct lifecycle deletion'
            USING ERRCODE = '42501';
    END IF;

    IF NOT pg_catalog.has_function_privilege(
        'atlas_auth_dev',
        'public.prune_unrecoverable_administrative_operations(uuid, uuid)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'runtime lifecycle maintenance function is unavailable'
            USING ERRCODE = '42501';
    END IF;
END;
$$;
