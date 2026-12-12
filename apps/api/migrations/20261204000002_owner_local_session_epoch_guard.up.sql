-- Preserve the Owner function contract while requiring local password and TOTP proof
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
    candidate_found := FOUND;
    assurance_time := pg_catalog.clock_timestamp();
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

-- Advance assurance when credential, TOTP material, or the epoch itself changes
CREATE FUNCTION public.invalidate_administrative_security_epoch()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF NEW.password_hash IS DISTINCT FROM OLD.password_hash
        OR NEW.totp_secret_encrypted IS DISTINCT FROM OLD.totp_secret_encrypted
        OR NEW.totp_enabled_at IS DISTINCT FROM OLD.totp_enabled_at
        OR NEW.administrative_security_epoch IS DISTINCT FROM OLD.administrative_security_epoch THEN
        NEW.administrative_security_epoch := OLD.administrative_security_epoch + 1;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER users_invalidate_administrative_security_epoch
    BEFORE UPDATE OF password_hash, totp_secret_encrypted, totp_enabled_at,
        administrative_security_epoch ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.invalidate_administrative_security_epoch();

-- Keep the trigger function under the same protected owner as Owner provisioning
DO $$
DECLARE
    trusted_owner NAME;
BEGIN
    SELECT pg_catalog.pg_get_userbyid(routine.proowner)
    INTO trusted_owner
    FROM pg_catalog.pg_proc AS routine
    WHERE routine.oid = 'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure;
    IF trusted_owner IS NULL THEN
        RAISE EXCEPTION 'Owner function owner is unavailable' USING ERRCODE = '42501';
    END IF;
    EXECUTE pg_catalog.format(
        'ALTER FUNCTION public.invalidate_administrative_security_epoch() OWNER TO %I',
        trusted_owner
    );
END;
$$;

REVOKE ALL ON FUNCTION public.provision_owner(UUID, UUID)
    FROM PUBLIC, atlas_auth_dev, atlas_auth_migrator, atlas_auth_provisioner;
GRANT EXECUTE ON FUNCTION public.provision_owner(UUID, UUID) TO atlas_auth_provisioner;
REVOKE ALL ON FUNCTION public.invalidate_administrative_security_epoch()
    FROM PUBLIC, atlas_auth_dev, atlas_auth_migrator, atlas_auth_provisioner;

-- Refuse unexpected function grants, ownership/path drift, or provisioner escalation
DO $$
DECLARE
    owner_oid OID;
    canonical_owner_oid OID;
    migrator_oid OID;
    provisioner_oid OID;
    unexpected_grant BOOLEAN;
BEGIN
    SELECT routine.proowner INTO owner_oid
    FROM pg_catalog.pg_proc AS routine
    WHERE routine.oid = 'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure;
    SELECT oid INTO provisioner_oid FROM pg_catalog.pg_roles
    WHERE rolname = 'atlas_auth_provisioner';
    SELECT oid INTO migrator_oid FROM pg_catalog.pg_roles
    WHERE rolname = 'atlas_auth_migrator';
    SELECT oid INTO canonical_owner_oid FROM pg_catalog.pg_roles
    WHERE rolname = 'atlas_auth_owner';
    IF owner_oid IS NULL OR canonical_owner_oid IS NULL
        OR migrator_oid IS NULL OR provisioner_oid IS NULL THEN
        RAISE EXCEPTION 'Owner, migrator, or provisioner role is unavailable' USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_proc AS routine
        WHERE routine.oid IN (
            'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure,
            'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure,
            'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure,
            'public.invalidate_administrative_security_epoch()'::pg_catalog.regprocedure
        )
        AND routine.proowner <> owner_oid
    ) THEN
        RAISE EXCEPTION 'unexpected protected function owner' USING ERRCODE = '42501';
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
            'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure,
            'public.invalidate_administrative_security_epoch()'::pg_catalog.regprocedure
        )
        AND privilege.privilege_type = 'EXECUTE'
        AND privilege.grantee <> routine.proowner
        AND (
            routine.oid IN (
                'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure,
                'public.invalidate_administrative_security_epoch()'::pg_catalog.regprocedure
            )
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
            'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure,
            'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure,
            'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure,
            'public.invalidate_administrative_security_epoch()'::pg_catalog.regprocedure
        )
        AND routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']
    ) THEN
        RAISE EXCEPTION 'unexpected protected function search_path' USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_trigger AS trigger
        WHERE trigger.tgrelid = 'public.users'::pg_catalog.regclass
            AND trigger.tgname = 'users_invalidate_administrative_security_epoch'
            AND trigger.tgfoid = 'public.invalidate_administrative_security_epoch()'::pg_catalog.regprocedure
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

    IF pg_catalog.has_table_privilege(
            provisioner_oid,
            'public.sessions'::pg_catalog.regclass,
            'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
        ) OR pg_catalog.has_any_column_privilege(
            provisioner_oid,
            'public.sessions'::pg_catalog.regclass,
            'SELECT,INSERT,UPDATE,REFERENCES'
        ) THEN
        RAISE EXCEPTION 'provisioner has direct authentication session access' USING ERRCODE = '42501';
    END IF;

    -- Reject session access through any role the provisioner can assume
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles AS accessible_role
        WHERE accessible_role.oid <> provisioner_oid
            AND (
                pg_catalog.pg_has_role(provisioner_oid, accessible_role.oid, 'MEMBER')
                OR pg_catalog.pg_has_role(provisioner_oid, accessible_role.oid, 'USAGE')
                OR pg_catalog.pg_has_role(provisioner_oid, accessible_role.oid, 'SET')
            )
            AND (
                pg_catalog.has_table_privilege(
                    accessible_role.oid,
                    'public.sessions'::pg_catalog.regclass,
                    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
                ) OR pg_catalog.has_any_column_privilege(
                    accessible_role.oid,
                    'public.sessions'::pg_catalog.regclass,
                    'SELECT,INSERT,UPDATE,REFERENCES'
                )
            )
    ) THEN
        RAISE EXCEPTION 'provisioner can assume a role with authentication session access' USING ERRCODE = '42501';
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
END;
$$;
