-- Replace the initial Owner eligibility function without changing its owner,
-- signature, restricted execution model, or candidate-row serialization.
CREATE OR REPLACE FUNCTION public.provision_owner(candidate_id UUID, operation_id UUID)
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
        -- Only explicitly verified linked Google identities satisfy the fallback.
        -- The parent user lock serializes the relevant identity-link mutations.
        FOR google_link IN
            SELECT provider_account_id
            FROM public.oauth_accounts
            WHERE user_id = candidate_id AND provider = 'google'
                AND provider_email_verified IS TRUE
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
            RAISE EXCEPTION 'owner already provisioned' USING ERRCODE = 'P1002';
        END IF;
        RAISE;
    END;
    RETURN event_id;
END;
$$;

-- CREATE OR REPLACE preserves ownership/ACL; restate the intended executable set.
REVOKE ALL ON FUNCTION public.provision_owner(UUID, UUID) FROM PUBLIC, atlas_auth_dev;
GRANT EXECUTE ON FUNCTION public.provision_owner(UUID, UUID) TO atlas_auth_provisioner;

-- Refuse any function grant or role membership outside the established contract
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
                pg_catalog.pg_has_role(role.oid, provisioner_oid, 'MEMBER')
                OR
                pg_catalog.pg_has_role(role.oid, provisioner_oid, 'USAGE')
                OR pg_catalog.pg_has_role(role.oid, provisioner_oid, 'SET')
            )
    ) THEN
        RAISE EXCEPTION 'unexpected access to provisioner role' USING ERRCODE = '42501';
    END IF;
END;
$$;
