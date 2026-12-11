-- Fail closed before replacing the protected function when required identities or relations are absent
DO $$
DECLARE
    required_relation_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO required_relation_count
    FROM pg_catalog.pg_class AS relation
    JOIN pg_catalog.pg_namespace AS namespace
        ON namespace.oid = relation.relnamespace
    WHERE namespace.nspname = 'public'
        AND relation.relname = ANY (ARRAY[
            'users', 'sessions', 'oauth_accounts', 'owner_assignment',
            'administrative_audit_events'
        ])
        AND relation.relkind IN ('r', 'p');

    IF required_relation_count <> 5
        OR pg_catalog.to_regprocedure('public.owner_password_hash_is_usable(text)') IS NULL
        OR pg_catalog.to_regprocedure('public.provision_owner(uuid,uuid)') IS NULL
        OR pg_catalog.to_regprocedure('public.owner_provisioning_status(uuid)') IS NULL
        OR pg_catalog.to_regprocedure('public.invalidate_administrative_security_epoch()') IS NULL
        OR NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles
            WHERE rolname IN (
                'atlas_auth_owner', 'atlas_auth_migrator', 'atlas_auth_provisioner'
            )
            GROUP BY () HAVING COUNT(*) = 3
        ) THEN
        RAISE EXCEPTION 'required Owner provisioning identities or objects are unavailable'
            USING ERRCODE = '42501';
    END IF;
END;
$$;

-- Keep the Owner eligibility boundary and classify committed winners consistently
CREATE OR REPLACE FUNCTION public.provision_owner(candidate_id UUID, operation_id UUID)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    candidate public.users%ROWTYPE;
    candidate_found BOOLEAN;
    assurance_time TIMESTAMPTZ;
    event_id UUID;
    violated_constraint TEXT;
    winner_count BIGINT;
    valid_winner_count BIGINT;
    winner_event_id UUID;
    winner_correlation_id UUID;
BEGIN
    IF candidate_id IS NULL OR operation_id IS NULL
        OR candidate_id = '00000000-0000-0000-0000-000000000000'::UUID
        OR operation_id = '00000000-0000-0000-0000-000000000000'::UUID THEN
        RAISE EXCEPTION 'invalid provisioning request' USING ERRCODE = 'P1001';
    END IF;

    SELECT COUNT(*),
           COUNT(audit.event_id) FILTER (WHERE
               audit.target_user_id = assignment.user_id
               AND audit.actor_kind = 'private_provisioner'
               AND audit.actor_user_id IS NULL
               AND audit.actor_session_id IS NULL
               AND audit.action = 'owner_provisioned'
               AND audit.outcome = 'success'
               AND audit.reason = 'owner_provisioning'
               AND audit.before_role = 'user'
               AND audit.after_role = 'owner'),
           (array_agg(audit.event_id))[1],
           (array_agg(audit.correlation_id))[1]
    INTO winner_count, valid_winner_count, winner_event_id, winner_correlation_id
    FROM public.owner_assignment AS assignment
    LEFT JOIN public.administrative_audit_events AS audit
        ON audit.event_id = assignment.audit_event_id;

    IF winner_count > 1 OR (winner_count = 1 AND
        (valid_winner_count <> 1 OR winner_event_id IS NULL OR winner_correlation_id IS NULL)) THEN
        RAISE EXCEPTION 'committed Owner assignment audit is inconsistent'
            USING ERRCODE = '42501';
    END IF;
    IF winner_count = 1 THEN
        IF winner_correlation_id = operation_id THEN
            RAISE EXCEPTION 'correlation already committed' USING ERRCODE = 'P1003';
        END IF;
        RAISE EXCEPTION 'owner already provisioned' USING ERRCODE = 'P1002';
    END IF;

    -- The candidate row lock serializes eligibility rechecks against account security changes
    SELECT * INTO candidate FROM public.users WHERE id = candidate_id FOR UPDATE;
    candidate_found := FOUND;
    assurance_time := pg_catalog.clock_timestamp();

    SELECT COUNT(*),
           COUNT(audit.event_id) FILTER (WHERE
               audit.target_user_id = assignment.user_id
               AND audit.actor_kind = 'private_provisioner'
               AND audit.actor_user_id IS NULL
               AND audit.actor_session_id IS NULL
               AND audit.action = 'owner_provisioned'
               AND audit.outcome = 'success'
               AND audit.reason = 'owner_provisioning'
               AND audit.before_role = 'user'
               AND audit.after_role = 'owner'),
           (array_agg(audit.event_id))[1],
           (array_agg(audit.correlation_id))[1]
    INTO winner_count, valid_winner_count, winner_event_id, winner_correlation_id
    FROM public.owner_assignment AS assignment
    LEFT JOIN public.administrative_audit_events AS audit
        ON audit.event_id = assignment.audit_event_id;

    IF winner_count > 1 OR (winner_count = 1 AND
        (valid_winner_count <> 1 OR winner_event_id IS NULL OR winner_correlation_id IS NULL)) THEN
        RAISE EXCEPTION 'committed Owner assignment audit is inconsistent'
            USING ERRCODE = '42501';
    END IF;
    IF winner_count = 1 THEN
        IF winner_correlation_id = operation_id THEN
            RAISE EXCEPTION 'correlation already committed' USING ERRCODE = 'P1003';
        END IF;
        RAISE EXCEPTION 'owner already provisioned' USING ERRCODE = 'P1002';
    END IF;

    IF NOT candidate_found OR candidate.status IS DISTINCT FROM 'active'
        OR candidate.email_verified_at IS NULL OR candidate.role IS DISTINCT FROM 'user'
        OR candidate.totp_enabled_at IS NULL OR candidate.totp_enabled_at > assurance_time
        OR candidate.totp_secret_encrypted IS NULL OR candidate.totp_secret_encrypted = '' THEN
        RAISE EXCEPTION 'candidate is not eligible' USING ERRCODE = 'P1001';
    END IF;

    IF NOT COALESCE(public.owner_password_hash_is_usable(candidate.password_hash), FALSE) THEN
        RAISE EXCEPTION 'candidate is not eligible' USING ERRCODE = 'P1001';
    END IF;

    -- A mixed account needs persisted local-password origin before its first Google link
    IF EXISTS (
        SELECT 1 FROM public.oauth_accounts AS linked_identity
        WHERE linked_identity.user_id = candidate_id AND linked_identity.provider = 'google'
    ) AND NOT EXISTS (
        SELECT 1
        FROM public.sessions AS historical_session
        WHERE historical_session.user_id = candidate_id
            AND historical_session.primary_authentication_method = 'password'
            AND historical_session.primary_authentication_verified_at IS NOT NULL
            AND historical_session.created_at <= assurance_time
            AND historical_session.created_at < (
                SELECT pg_catalog.min(google_identity.created_at)
                FROM public.oauth_accounts AS google_identity
                WHERE google_identity.user_id = candidate_id
                    AND google_identity.provider = 'google'
            )
    ) THEN
        RAISE EXCEPTION 'candidate is not eligible' USING ERRCODE = 'P1001';
    END IF;

    -- Evaluate persisted proof against the current user epoch after acquiring its row lock
    IF NOT EXISTS (
        SELECT 1
        FROM public.sessions AS proof_session
        WHERE proof_session.user_id = candidate_id
            AND proof_session.primary_authentication_method = 'password'
            AND proof_session.primary_authentication_verified_at IS NOT NULL
            AND proof_session.second_factor_type = 'totp'
            AND proof_session.second_factor_verified_at IS NOT NULL
            AND proof_session.primary_authentication_verified_at <= proof_session.second_factor_verified_at
            AND proof_session.second_factor_verified_at <= assurance_time
            AND proof_session.created_at >= candidate.totp_enabled_at
            AND proof_session.created_at <= assurance_time
            AND proof_session.administrative_security_epoch >= 0
            AND proof_session.administrative_security_epoch = candidate.administrative_security_epoch
    ) THEN
        RAISE EXCEPTION 'candidate is not eligible' USING ERRCODE = 'P1001';
    END IF;

    -- The exception subtransaction contains both the success audit and singleton assignment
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
            SELECT COUNT(*),
                   COUNT(audit.event_id) FILTER (WHERE
                       audit.target_user_id = assignment.user_id
                       AND audit.actor_kind = 'private_provisioner'
                       AND audit.actor_user_id IS NULL
                       AND audit.actor_session_id IS NULL
                       AND audit.action = 'owner_provisioned'
                       AND audit.outcome = 'success'
                       AND audit.reason = 'owner_provisioning'
                       AND audit.before_role = 'user'
                       AND audit.after_role = 'owner'),
                   (array_agg(audit.event_id))[1],
                   (array_agg(audit.correlation_id))[1]
            INTO winner_count, valid_winner_count, winner_event_id, winner_correlation_id
            FROM public.owner_assignment AS assignment
            LEFT JOIN public.administrative_audit_events AS audit
                ON audit.event_id = assignment.audit_event_id;

            IF winner_count = 0 THEN
                RAISE EXCEPTION 'Owner assignment conflict is not visible to this transaction'
                    USING ERRCODE = '40001';
            END IF;
            IF winner_count <> 1 OR valid_winner_count <> 1
                OR winner_event_id IS NULL OR winner_correlation_id IS NULL THEN
                RAISE EXCEPTION 'committed Owner assignment audit is inconsistent'
                    USING ERRCODE = '42501';
            END IF;
            IF winner_correlation_id = operation_id THEN
                RAISE EXCEPTION 'correlation already committed' USING ERRCODE = 'P1003';
            END IF;
            RAISE EXCEPTION 'owner already provisioned' USING ERRCODE = 'P1002';
        END IF;
        RAISE;
    END;
    RETURN event_id;
END;
$$;

-- Preserve protected function ownership, EXECUTE ACLs, search paths, trigger and role boundaries
DO $$
DECLARE
    owner_oid OID;
    canonical_owner_oid OID;
    migrator_oid OID;
    provisioner_oid OID;
    database_oid OID;
    database_owner_oid OID;
    public_schema_oid OID;
    public_schema_owner_oid OID;
    sessions_oid OID;
    sessions_owner_oid OID;
    password_hash_function_oid OID;
    provision_owner_function_oid OID;
    provisioning_status_function_oid OID;
    epoch_trigger_function_oid OID;
    unexpected_grant BOOLEAN;
    unsafe_authority BOOLEAN;
BEGIN
    password_hash_function_oid := pg_catalog.to_regprocedure(
        'public.owner_password_hash_is_usable(text)'
    )::OID;
    provision_owner_function_oid := pg_catalog.to_regprocedure(
        'public.provision_owner(uuid,uuid)'
    )::OID;
    provisioning_status_function_oid := pg_catalog.to_regprocedure(
        'public.owner_provisioning_status(uuid)'
    )::OID;
    epoch_trigger_function_oid := pg_catalog.to_regprocedure(
        'public.invalidate_administrative_security_epoch()'
    )::OID;

    SELECT routine.proowner INTO owner_oid
    FROM pg_catalog.pg_proc AS routine
    WHERE routine.oid = provision_owner_function_oid;
    SELECT oid INTO provisioner_oid FROM pg_catalog.pg_roles
    WHERE rolname = 'atlas_auth_provisioner';
    SELECT oid INTO migrator_oid FROM pg_catalog.pg_roles
    WHERE rolname = 'atlas_auth_migrator';
    SELECT oid INTO canonical_owner_oid FROM pg_catalog.pg_roles
    WHERE rolname = 'atlas_auth_owner';
    SELECT oid, datdba INTO database_oid, database_owner_oid
    FROM pg_catalog.pg_database
    WHERE datname = pg_catalog.current_database();
    SELECT oid, nspowner INTO public_schema_oid, public_schema_owner_oid
    FROM pg_catalog.pg_namespace
    WHERE nspname = 'public';
    SELECT oid, relowner INTO sessions_oid, sessions_owner_oid
    FROM pg_catalog.pg_class
    WHERE relnamespace = public_schema_oid AND relname = 'sessions'
        AND relkind IN ('r', 'p');

    IF password_hash_function_oid IS NULL OR provision_owner_function_oid IS NULL
        OR provisioning_status_function_oid IS NULL OR epoch_trigger_function_oid IS NULL
        OR owner_oid IS NULL OR canonical_owner_oid IS NULL
        OR migrator_oid IS NULL OR provisioner_oid IS NULL
        OR database_oid IS NULL OR database_owner_oid IS NULL
        OR public_schema_oid IS NULL OR public_schema_owner_oid IS NULL
        OR sessions_oid IS NULL OR sessions_owner_oid IS NULL THEN
        RAISE EXCEPTION 'Owner, migrator, provisioner, or protected object is unavailable'
            USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc AS routine
        WHERE routine.oid IN (
            password_hash_function_oid,
            provision_owner_function_oid,
            provisioning_status_function_oid,
            epoch_trigger_function_oid
        )
        AND routine.proowner <> owner_oid
    ) THEN
        RAISE EXCEPTION 'unexpected protected function owner' USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc AS routine
        WHERE routine.oid IN (
            password_hash_function_oid,
            provision_owner_function_oid,
            provisioning_status_function_oid,
            epoch_trigger_function_oid
        )
        AND routine.prosecdef IS DISTINCT FROM (
            routine.oid IN (
                provision_owner_function_oid,
                provisioning_status_function_oid,
                epoch_trigger_function_oid
            )
        )
    ) THEN
        RAISE EXCEPTION 'unexpected protected function security mode' USING ERRCODE = '42501';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_proc AS routine
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(routine.proacl, pg_catalog.acldefault('f', routine.proowner))
        ) AS privilege
        WHERE routine.oid IN (
            password_hash_function_oid,
            provision_owner_function_oid,
            provisioning_status_function_oid,
            epoch_trigger_function_oid
        )
        AND privilege.privilege_type = 'EXECUTE'
        AND privilege.grantee <> routine.proowner
        AND (
            routine.oid IN (password_hash_function_oid, epoch_trigger_function_oid)
            OR privilege.grantee <> provisioner_oid
            OR privilege.is_grantable
        )
    ) INTO unexpected_grant;
    IF unexpected_grant THEN
        RAISE EXCEPTION 'unexpected protected function grant' USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc AS routine
        WHERE routine.oid IN (
            password_hash_function_oid,
            provision_owner_function_oid,
            provisioning_status_function_oid,
            epoch_trigger_function_oid
        )
        AND routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']
    ) THEN
        RAISE EXCEPTION 'unexpected protected function search_path' USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger AS trigger
        WHERE trigger.tgrelid = 'public.users'::pg_catalog.regclass
            AND trigger.tgname = 'users_invalidate_administrative_security_epoch'
            AND trigger.tgfoid = epoch_trigger_function_oid
            AND trigger.tgenabled = 'O' AND NOT trigger.tgisinternal
    ) THEN
        RAISE EXCEPTION 'credential epoch trigger is unavailable' USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles AS role
        WHERE NOT role.rolsuper AND role.oid <> provisioner_oid
            AND (
                pg_catalog.pg_has_role(role.oid, provisioner_oid, 'MEMBER')
                OR pg_catalog.pg_has_role(role.oid, provisioner_oid, 'USAGE')
                OR pg_catalog.pg_has_role(role.oid, provisioner_oid, 'SET')
            )
    ) THEN
        RAISE EXCEPTION 'unexpected access to provisioner role' USING ERRCODE = '42501';
    END IF;

    IF pg_catalog.pg_has_role(provisioner_oid, owner_oid, 'MEMBER')
        OR pg_catalog.pg_has_role(provisioner_oid, owner_oid, 'USAGE')
        OR pg_catalog.pg_has_role(provisioner_oid, owner_oid, 'SET')
        OR pg_catalog.pg_has_role(provisioner_oid, canonical_owner_oid, 'MEMBER')
        OR pg_catalog.pg_has_role(provisioner_oid, canonical_owner_oid, 'USAGE')
        OR pg_catalog.pg_has_role(provisioner_oid, canonical_owner_oid, 'SET')
        OR pg_catalog.pg_has_role(provisioner_oid, migrator_oid, 'MEMBER')
        OR pg_catalog.pg_has_role(provisioner_oid, migrator_oid, 'USAGE')
        OR pg_catalog.pg_has_role(provisioner_oid, migrator_oid, 'SET') THEN
        RAISE EXCEPTION 'provisioner has protected role membership' USING ERRCODE = '42501';
    END IF;

    WITH provisioner_roles AS (
        SELECT role.oid, role.rolsuper, role.rolcreaterole, role.rolcreatedb,
               role.rolreplication, role.rolbypassrls
        FROM pg_catalog.pg_roles AS role
        WHERE role.oid = provisioner_oid
            OR pg_catalog.pg_has_role(provisioner_oid, role.oid, 'MEMBER')
            OR pg_catalog.pg_has_role(provisioner_oid, role.oid, 'USAGE')
            OR pg_catalog.pg_has_role(provisioner_oid, role.oid, 'SET')
    ), roles_with_unsafe_authority AS (
        SELECT reachable.oid
        FROM provisioner_roles AS reachable
        WHERE reachable.rolsuper OR reachable.rolcreaterole OR reachable.rolcreatedb
            OR reachable.rolreplication OR reachable.rolbypassrls
            OR pg_catalog.has_table_privilege(
                reachable.oid, sessions_oid,
                'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'
            )
            OR pg_catalog.has_any_column_privilege(
                reachable.oid, sessions_oid, 'SELECT,INSERT,UPDATE,REFERENCES'
            )
            OR reachable.oid = sessions_owner_oid
            OR pg_catalog.pg_has_role(reachable.oid, sessions_owner_oid, 'USAGE')
            OR reachable.oid = database_owner_oid
            OR pg_catalog.pg_has_role(reachable.oid, database_owner_oid, 'USAGE')
            OR pg_catalog.has_database_privilege(reachable.oid, database_oid, 'CREATE')
            OR reachable.oid = public_schema_owner_oid
            OR pg_catalog.pg_has_role(reachable.oid, public_schema_owner_oid, 'USAGE')
            OR pg_catalog.has_schema_privilege(reachable.oid, public_schema_oid, 'CREATE')
            OR reachable.oid IN (owner_oid, canonical_owner_oid, migrator_oid)
    ), roles_that_can_regrant_unsafe_authority AS (
        SELECT possible_grant.oid
        FROM pg_catalog.pg_roles AS possible_grant
        WHERE EXISTS (
            SELECT 1 FROM roles_with_unsafe_authority AS unsafe_role
            WHERE unsafe_role.oid = possible_grant.oid
                OR pg_catalog.pg_has_role(possible_grant.oid, unsafe_role.oid, 'MEMBER')
                OR pg_catalog.pg_has_role(possible_grant.oid, unsafe_role.oid, 'USAGE')
                OR pg_catalog.pg_has_role(possible_grant.oid, unsafe_role.oid, 'SET')
        )
    )
    SELECT EXISTS (SELECT 1 FROM roles_with_unsafe_authority)
        OR EXISTS (
            SELECT 1
            FROM pg_catalog.pg_auth_members AS membership
            JOIN provisioner_roles AS grantor
                ON grantor.oid = membership.member
            JOIN roles_that_can_regrant_unsafe_authority AS granted_role
                ON granted_role.oid = membership.roleid
            WHERE membership.admin_option
        )
    INTO unsafe_authority;

    IF unsafe_authority THEN
        RAISE EXCEPTION 'provisioner can reach unsafe session or role authority'
            USING ERRCODE = '42501';
    END IF;
END;
$$;
