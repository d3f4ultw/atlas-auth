-- Match the current Argon2 verifier's stored representation without exposing it
CREATE FUNCTION public.owner_password_hash_is_usable(candidate TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    fields TEXT[];
    field_index INTEGER := 3;
    field_count INTEGER;
    parameter TEXT;
    pair TEXT[];
    parameter_value TEXT;
    encoded TEXT;
    decoded BYTEA;
    value_number BIGINT;
    memory_cost BIGINT := 19456;
    time_cost BIGINT := 2;
    parallelism BIGINT := 1;
    salt_text TEXT;
    digest_text TEXT;
BEGIN
    -- The complete verifier-compatible format is bounded by its component limits
    IF pg_catalog.octet_length(candidate) > 400 THEN
        RETURN FALSE;
    END IF;
    fields := pg_catalog.string_to_array(candidate, '$');
    field_count := pg_catalog.array_length(fields, 1);
    IF field_count IS NULL OR field_count < 4 OR fields[1] <> ''
        OR fields[2] NOT IN ('argon2d', 'argon2i', 'argon2id') THEN
        RETURN FALSE;
    END IF;

    -- The verifier defaults an absent version to 19
    IF pg_catalog.left(fields[field_index], 2) = 'v='
        AND pg_catalog.strpos(fields[field_index], ',') = 0 THEN
        IF fields[field_index] NOT IN ('v=16', 'v=19') THEN
            RETURN FALSE;
        END IF;
        field_index := field_index + 1;
    END IF;

    -- The Rust parser permits repeated parameters and uses the final value
    IF pg_catalog.strpos(fields[field_index], '=') > 0 THEN
        IF pg_catalog.octet_length(fields[field_index]) > 127 THEN
            RETURN FALSE;
        END IF;
        FOREACH parameter IN ARRAY pg_catalog.string_to_array(fields[field_index], ',') LOOP
            pair := pg_catalog.string_to_array(parameter, '=');
            IF pg_catalog.array_length(pair, 1) IS DISTINCT FROM 2 THEN
                RETURN FALSE;
            END IF;
            parameter_value := pair[2];
            IF pg_catalog.octet_length(parameter_value) > 64 THEN
                RETURN FALSE;
            END IF;
            IF pair[1] IN ('m', 't', 'p') THEN
                IF parameter_value COLLATE pg_catalog."C" !~ '^(0|[1-9][0-9]{0,9})$' THEN
                    RETURN FALSE;
                END IF;
                value_number := parameter_value::BIGINT;
                IF value_number > 4294967295 THEN
                    RETURN FALSE;
                END IF;
                CASE pair[1]
                    WHEN 'm' THEN memory_cost := value_number;
                    WHEN 't' THEN time_cost := value_number;
                    WHEN 'p' THEN parallelism := value_number;
                END CASE;
            ELSIF pair[1] IN ('keyid', 'data') THEN
                encoded := parameter_value;
                IF encoded COLLATE pg_catalog."C" !~ '^[A-Za-z0-9+/]*$'
                    OR pg_catalog.length(encoded) % 4 = 1 THEN
                    RETURN FALSE;
                END IF;
                decoded := pg_catalog.decode(encoded || pg_catalog.repeat('=', (4 - pg_catalog.length(encoded) % 4) % 4), 'base64');
                IF pg_catalog.rtrim(pg_catalog.replace(pg_catalog.encode(decoded, 'base64'), E'\n', ''), '=') <> encoded
                    OR (pair[1] = 'keyid' AND pg_catalog.octet_length(decoded) > 8)
                    OR (pair[1] = 'data' AND pg_catalog.octet_length(decoded) > 32) THEN
                    RETURN FALSE;
                END IF;
            ELSE
                RETURN FALSE;
            END IF;
        END LOOP;
        field_index := field_index + 1;
    END IF;

    IF parallelism < 1 OR parallelism > 16777215
        OR memory_cost < 8 * parallelism OR time_cost < 1
        OR field_count <> field_index + 1 THEN
        RETURN FALSE;
    END IF;
    salt_text := fields[field_index];
    digest_text := fields[field_index + 1];
    IF pg_catalog.length(salt_text) < 4 OR pg_catalog.length(salt_text) > 64
        OR pg_catalog.length(digest_text) > 86 THEN
        RETURN FALSE;
    END IF;
    FOREACH encoded IN ARRAY ARRAY[salt_text, digest_text] LOOP
        IF encoded COLLATE pg_catalog."C" !~ '^[A-Za-z0-9+/]*$'
            OR pg_catalog.length(encoded) % 4 = 1 THEN
            RETURN FALSE;
        END IF;
        decoded := pg_catalog.decode(encoded || pg_catalog.repeat('=', (4 - pg_catalog.length(encoded) % 4) % 4), 'base64');
        IF pg_catalog.rtrim(pg_catalog.replace(pg_catalog.encode(decoded, 'base64'), E'\n', ''), '=') <> encoded THEN
            RETURN FALSE;
        END IF;
        IF encoded = salt_text AND pg_catalog.octet_length(decoded) < 8 THEN
            RETURN FALSE;
        END IF;
    END LOOP;
    decoded := pg_catalog.decode(digest_text || pg_catalog.repeat('=', (4 - pg_catalog.length(digest_text) % 4) % 4), 'base64');
    RETURN pg_catalog.octet_length(decoded) BETWEEN 10 AND 64;
EXCEPTION
    WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN
        RETURN FALSE;
END;
$$;

REVOKE ALL ON FUNCTION public.owner_password_hash_is_usable(TEXT) FROM PUBLIC, atlas_auth_dev, atlas_auth_provisioner;

-- The candidate lock serializes every user-field eligibility writer
CREATE FUNCTION public.provision_owner(candidate_id UUID, operation_id UUID)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    candidate public.users%ROWTYPE;
    google_link RECORD;
    google_usable BOOLEAN := FALSE;
    event_id UUID;
    violated_constraint TEXT;
    winning_correlation_id UUID;
BEGIN
    IF candidate_id IS NULL OR operation_id IS NULL
        OR candidate_id = '00000000-0000-0000-0000-000000000000'::UUID
        OR operation_id = '00000000-0000-0000-0000-000000000000'::UUID THEN
        RAISE EXCEPTION 'invalid provisioning request' USING ERRCODE = 'P1001';
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.owner_assignment AS assignment
        JOIN public.administrative_audit_events AS audit
            ON audit.event_id = assignment.audit_event_id
        WHERE audit.correlation_id = operation_id
    ) THEN
        RAISE EXCEPTION 'correlation already committed' USING ERRCODE = 'P1003';
    END IF;
    IF EXISTS (SELECT 1 FROM public.owner_assignment) THEN
        RAISE EXCEPTION 'owner already provisioned' USING ERRCODE = 'P1002';
    END IF;

    SELECT * INTO candidate FROM public.users WHERE id = candidate_id FOR UPDATE;
    IF NOT FOUND OR candidate.status IS DISTINCT FROM 'active'
        OR candidate.email_verified_at IS NULL OR candidate.role IS DISTINCT FROM 'user'
        OR candidate.totp_enabled_at IS NULL
        OR candidate.totp_secret_encrypted IS NULL OR candidate.totp_secret_encrypted = '' THEN
        RAISE EXCEPTION 'candidate is not eligible' USING ERRCODE = 'P1001';
    END IF;

    IF NOT COALESCE(public.owner_password_hash_is_usable(candidate.password_hash), FALSE) THEN
        -- Existing matching links are locked against update and deletion
        -- The parent lock also conflicts with a concurrent foreign-key insertion
        FOR google_link IN
            SELECT provider_account_id
            FROM public.oauth_accounts
            WHERE user_id = candidate_id AND provider = 'google'
                AND pg_catalog.octet_length(pg_catalog.convert_to(provider_account_id, 'UTF8')) BETWEEN 1 AND 255
                AND pg_catalog.octet_length(pg_catalog.convert_to(provider_account_id, 'UTF8')) = pg_catalog.length(provider_account_id)
            ORDER BY id FOR UPDATE
        LOOP
            google_usable := TRUE;
            EXIT;
        END LOOP;
        IF NOT google_usable THEN
            RAISE EXCEPTION 'candidate is not eligible' USING ERRCODE = 'P1001';
        END IF;
    END IF;

    -- The enclosing statement rolls back both records on any assignment failure
    BEGIN
        INSERT INTO public.administrative_audit_events
            (actor_kind, target_user_id, action, outcome, reason, before_role, after_role, correlation_id)
        VALUES
            ('private_provisioner', candidate_id, 'owner_provisioned', 'success',
             'owner_provisioning', 'user', 'owner', operation_id)
        RETURNING administrative_audit_events.event_id INTO event_id;

        INSERT INTO public.owner_assignment (user_id, audit_event_id)
        VALUES (candidate_id, event_id);
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS violated_constraint = CONSTRAINT_NAME;
        IF violated_constraint IN ('owner_assignment_pkey', 'owner_assignment_user_id_key') THEN
            SELECT audit.correlation_id
            INTO winning_correlation_id
            FROM public.owner_assignment AS assignment
            JOIN public.administrative_audit_events AS audit
                ON audit.event_id = assignment.audit_event_id
            WHERE assignment.singleton = TRUE;
            IF winning_correlation_id = operation_id THEN
                RAISE EXCEPTION 'correlation already committed' USING ERRCODE = 'P1003';
            END IF;
            RAISE EXCEPTION 'owner already provisioned' USING ERRCODE = 'P1002';
        END IF;
        RAISE;
    END;
    RETURN event_id;
END;
$$;

-- Reconciliation exposes only the assignment linked to the requested correlation
CREATE FUNCTION public.owner_provisioning_status(operation_id UUID)
RETURNS TABLE(target_user_id UUID, event_id UUID)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT assignment.user_id, audit.event_id
    FROM public.owner_assignment AS assignment
    JOIN public.administrative_audit_events AS audit
        ON audit.event_id = assignment.audit_event_id
    WHERE audit.correlation_id = operation_id
        AND audit.target_user_id = assignment.user_id
        AND audit.action = 'owner_provisioned' AND audit.outcome = 'success';
$$;

REVOKE ALL ON FUNCTION public.provision_owner(UUID, UUID) FROM PUBLIC, atlas_auth_dev;
REVOKE ALL ON FUNCTION public.owner_provisioning_status(UUID) FROM PUBLIC, atlas_auth_dev;
GRANT EXECUTE ON FUNCTION public.provision_owner(UUID, UUID) TO atlas_auth_provisioner;
GRANT EXECUTE ON FUNCTION public.owner_provisioning_status(UUID) TO atlas_auth_provisioner;

-- Refuse inherited default grants or provisioner memberships outside this contract
DO $$
DECLARE
    provisioner_oid OID;
    unexpected_grant BOOLEAN;
BEGIN
    SELECT oid INTO provisioner_oid FROM pg_catalog.pg_roles
    WHERE rolname = 'atlas_auth_provisioner';
    IF provisioner_oid IS NULL THEN
        RAISE EXCEPTION 'provisioner role is unavailable' USING ERRCODE = '42501';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS routine
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(routine.proacl, pg_catalog.acldefault('f', routine.proowner))
        ) AS privilege
        WHERE routine.oid IN (
            'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure,
            'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure,
            'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure
        )
        AND privilege.privilege_type = 'EXECUTE'
        AND privilege.grantee <> routine.proowner
        AND (
            routine.oid = 'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure
            OR privilege.grantee <> provisioner_oid
            OR privilege.is_grantable
        )
    ) INTO unexpected_grant;
    IF unexpected_grant THEN
        RAISE EXCEPTION 'unexpected owner provisioning function grant' USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles AS role
        WHERE NOT role.rolsuper AND role.oid <> provisioner_oid
            AND (
                pg_catalog.pg_has_role(role.oid, provisioner_oid, 'USAGE')
                OR pg_catalog.pg_has_role(role.oid, provisioner_oid, 'SET')
            )
    ) THEN
        RAISE EXCEPTION 'unexpected access to provisioner role' USING ERRCODE = '42501';
    END IF;
END;
$$;
