-- Persist ordinary roles separately from the permanent owner assignment
ALTER TABLE public.users
    ADD COLUMN role TEXT NOT NULL DEFAULT 'user',
    ADD CONSTRAINT users_role_check CHECK (role IN ('user', 'admin', 'support'));

-- Identity snapshots deliberately survive deletion of ordinary users/sessions
CREATE TABLE public.administrative_audit_events (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    happened_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    actor_kind TEXT NOT NULL,
    actor_user_id UUID NULL,
    actor_session_id UUID NULL,
    target_user_id UUID NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT NOT NULL,
    before_role TEXT NULL,
    after_role TEXT NULL,
    correlation_id UUID NOT NULL,
    request_id UUID NULL,
    database_session_user TEXT NOT NULL DEFAULT SESSION_USER,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT administrative_audit_actor_kind_check
        CHECK (actor_kind IN ('user', 'private_provisioner')),
    CONSTRAINT administrative_audit_actor_identity_check
        CHECK (
            (actor_kind = 'user' AND actor_user_id IS NOT NULL)
            OR (actor_kind = 'private_provisioner'
                AND actor_user_id IS NULL AND actor_session_id IS NULL)
        ),
    CONSTRAINT administrative_audit_action_check
        CHECK (action IN (
            'owner_provisioned', 'role_changed', 'user_suspended',
            'user_reactivated', 'sessions_revoked',
            'administrative_recovery_dispatched', 'email_verification_dispatched'
        )),
    CONSTRAINT administrative_audit_outcome_check
        CHECK (outcome IN ('success', 'denied')),
    CONSTRAINT administrative_audit_reason_check
        CHECK (reason IN (
            'owner_provisioning', 'role_assignment', 'status_change',
            'session_revocation', 'recovery_dispatch', 'verification_dispatch',
            'unauthorized', 'invalid_target', 'invalid_state', 'protected_owner'
        )),
    CONSTRAINT administrative_audit_before_role_check
        CHECK (before_role IN ('user', 'admin', 'support', 'owner')),
    CONSTRAINT administrative_audit_after_role_check
        CHECK (after_role IN ('user', 'admin', 'support', 'owner')),
    CONSTRAINT administrative_audit_role_change_check
        CHECK (action <> 'role_changed' OR outcome <> 'success' OR (
            actor_kind = 'user' AND reason = 'role_assignment'
            AND before_role IS NOT NULL AND after_role IS NOT NULL
            AND before_role IN ('user', 'admin', 'support')
            AND after_role IN ('user', 'admin', 'support')
            AND before_role <> after_role
        )),
    CONSTRAINT administrative_audit_owner_provisioning_check
        CHECK (action <> 'owner_provisioned' OR outcome <> 'success' OR (
            actor_kind = 'private_provisioner' AND reason = 'owner_provisioning'
            AND before_role IS NOT NULL AND before_role = 'user'
            AND after_role IS NOT NULL AND after_role = 'owner'
        )),
    -- No unstructured metadata is admitted before a reviewed field contract exists
    CONSTRAINT administrative_audit_metadata_check CHECK (metadata = '{}'::jsonb)
);

CREATE INDEX administrative_audit_events_happened_at_idx
    ON public.administrative_audit_events (happened_at DESC, event_id);
CREATE INDEX administrative_audit_events_target_user_id_idx
    ON public.administrative_audit_events (target_user_id, happened_at DESC);
CREATE INDEX administrative_audit_events_correlation_id_idx
    ON public.administrative_audit_events (correlation_id);

CREATE TABLE public.owner_assignment (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE,
    user_id UUID NOT NULL UNIQUE,
    provisioned_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    audit_event_id UUID NOT NULL UNIQUE,
    CONSTRAINT owner_assignment_singleton_check CHECK (singleton),
    CONSTRAINT owner_assignment_user_id_fkey
        FOREIGN KEY (user_id) REFERENCES public.users (id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT owner_assignment_audit_event_id_fkey
        FOREIGN KEY (audit_event_id)
        REFERENCES public.administrative_audit_events (event_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

-- The user-row lock also coordinates with future provisioning and role writers
CREATE FUNCTION public.validate_owner_assignment()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    assigned_role TEXT;
BEGIN
    SELECT role INTO assigned_role FROM public.users
    WHERE id = NEW.user_id FOR UPDATE;
    IF assigned_role IS DISTINCT FROM 'user' THEN
        RAISE EXCEPTION 'owner assignment requires the user base role'
            USING ERRCODE = '23514';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.administrative_audit_events
        WHERE event_id = NEW.audit_event_id
            AND target_user_id = NEW.user_id
            AND action = 'owner_provisioned' AND outcome = 'success'
    ) THEN
        RAISE EXCEPTION 'owner assignment requires its successful audit event'
            USING ERRCODE = '23514';
    END IF;
    NEW.provisioned_at := statement_timestamp();
    RETURN NEW;
END;
$$;

CREATE TRIGGER owner_assignment_validate
    BEFORE INSERT ON public.owner_assignment
    FOR EACH ROW EXECUTE FUNCTION public.validate_owner_assignment();

-- The effective login identity and event time come only from the database
CREATE FUNCTION public.set_administrative_audit_origin()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    NEW.happened_at := statement_timestamp();
    NEW.database_session_user := SESSION_USER;
    RETURN NEW;
END;
$$;

CREATE TRIGGER administrative_audit_origin
    BEFORE INSERT ON public.administrative_audit_events
    FOR EACH ROW EXECUTE FUNCTION public.set_administrative_audit_origin();

-- ACL separation is additionally required to prevent trigger/DDL bypass
CREATE FUNCTION public.reject_protected_rbac_history_change()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'protected RBAC history is immutable'
        USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER administrative_audit_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON public.administrative_audit_events
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.reject_protected_rbac_history_change();

CREATE TRIGGER owner_assignment_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON public.owner_assignment
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.reject_protected_rbac_history_change();

-- The protected owner can still use ordinary identity-independent self-service
CREATE FUNCTION public.protect_owner_user_identity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.owner_assignment WHERE user_id = OLD.id) THEN
        IF TG_OP = 'DELETE' THEN
            RAISE EXCEPTION 'the owner user cannot be deleted'
                USING ERRCODE = '42501';
        END IF;
        IF NEW.id IS DISTINCT FROM OLD.id
            OR NEW.role IS DISTINCT FROM OLD.role
            OR NEW.status IS DISTINCT FROM OLD.status THEN
            RAISE EXCEPTION 'the owner identity, role and status are protected'
                USING ERRCODE = '42501';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER users_protect_owner_identity
    BEFORE UPDATE OR DELETE ON public.users
    FOR EACH ROW EXECUTE FUNCTION public.protect_owner_user_identity();

REVOKE ALL ON TABLE public.owner_assignment FROM PUBLIC;
REVOKE ALL ON TABLE public.administrative_audit_events FROM PUBLIC;
REVOKE ALL ON FUNCTION public.set_administrative_audit_origin() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.reject_protected_rbac_history_change() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.protect_owner_user_identity() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.validate_owner_assignment() FROM PUBLIC;
