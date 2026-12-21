-- GENERATED FILE: database-schema-bootstrap; DO NOT EDIT.
-- PostgreSQL: 19
-- Dump source PostgreSQL: 19
-- Dump client PostgreSQL: 19
-- Fingerprint format: repository-relative-sha256-v1
-- Source migration fingerprint: fa3c69524d67c130d9cc611e5d37bd47fec954f5fb3e3075bd5b3ad221914b6d
-- Migration versions: 20250708120001_core_auth_schema,20250708120002_password_reset_tokens,20250708120003_oauth_states,20250709000001_totp_columns,20250709000002_recovery_codes,20250709000003_auth_challenges,20250709000004_two_factor_pending,20250716000001_email_change_tokens,20250720000001_email_verification_tokens,20260701000001_password_reset_cycles,20260701000002_password_reset_delivery_reservations,20260903000001_split_user_name,20260905000001_sensitive_reauth_challenges,20260906000001_sensitive_reauth_page_access,20260906000002_sensitive_reauth_proof_lineage,20260906000003_sensitive_reauth_visit_state,20260908000001_password_update_access_grant,20260914000001_oauth_browser_binding,20260914000002_oauth_pkce_verifier,20260918000001_sensitive_google_oidc_reauth,20260922000001_registration_work_outbox,20260923000001_email_verification_generation,20261202000001_rbac_role_persistence,20261203000001_owner_provisioning,20261203000002_administrative_session_assurance,20261203000003_transactional_administrative_authorization,20261204000001_owner_google_verification,20261204000002_owner_local_session_epoch_guard,20261211000001_rbac_database_security_concurrency,20261214000001_administrative_email_intents
-- Snapshot contains schema definitions only; migration-history rows are omitted.
--
-- PostgreSQL database dump
--


-- Dumped from database version 19.0
-- Dumped by pg_dump version 19.0

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
--

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;


--
--

CREATE FUNCTION public.advance_administrative_email_intent() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    now_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
    token_cleanup_only BOOLEAN;
BEGIN
    IF NEW.operation_id IS DISTINCT FROM OLD.operation_id
        OR NEW.target_user_id IS DISTINCT FROM OLD.target_user_id
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.key_version IS DISTINCT FROM OLD.key_version
        OR NEW.nonce IS DISTINCT FROM OLD.nonce
        OR NEW.ciphertext IS DISTINCT FROM OLD.ciphertext
        OR NEW.message_id IS DISTINCT FROM OLD.message_id
        OR NEW.created_at IS DISTINCT FROM OLD.created_at
        OR (NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            AND NEW.recovery_token_id IS NOT NULL)
        OR (NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id
            AND NEW.verification_token_id IS NOT NULL) THEN
        RAISE EXCEPTION 'administrative email intent identity and payload are immutable'
            USING ERRCODE = '23514';
    END IF;

    token_cleanup_only := NEW.state = OLD.state
        AND ((NEW.recovery_token_id IS NOT DISTINCT FROM OLD.recovery_token_id
                OR (NEW.recovery_token_id IS NULL
                    AND (OLD.state = 'failed' OR NOT EXISTS (
                        SELECT 1 FROM public.password_reset_tokens AS token
                        WHERE token.id = OLD.recovery_token_id
                    ))))
            AND (NEW.verification_token_id IS NOT DISTINCT FROM OLD.verification_token_id
                OR (NEW.verification_token_id IS NULL
                    AND (OLD.state = 'failed' OR NOT EXISTS (
                        SELECT 1 FROM public.email_verification_tokens AS token
                        WHERE token.id = OLD.verification_token_id
                    )))))
        AND (NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            OR NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id)
        AND NEW.attempt_count = OLD.attempt_count
        AND NEW.next_attempt_at = OLD.next_attempt_at
        AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id
        AND NEW.lease_expires_at IS NOT DISTINCT FROM OLD.lease_expires_at
        AND NEW.submitted_at IS NOT DISTINCT FROM OLD.submitted_at
        AND NEW.token_finalized_at IS NOT DISTINCT FROM OLD.token_finalized_at
        AND NEW.last_error_category IS NOT DISTINCT FROM OLD.last_error_category;

    IF NEW.state IS DISTINCT FROM OLD.state THEN
        IF NOT (
            (OLD.state IN ('pending', 'retry_pending') AND NEW.state IN ('dispatching', 'cancelled'))
            OR (OLD.state = 'dispatching' AND NEW.state IN (
                'retry_pending', 'submitted', 'failed', 'dispatch_unknown'
            ))
            OR (OLD.state = 'dispatch_unknown' AND NEW.state = 'submitted'
                AND OLD.last_error_category IS NOT DISTINCT FROM 'lease_expired'
                AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id)
            OR (OLD.state = 'dispatch_unknown'
                AND OLD.last_error_category IS NOT DISTINCT FROM 'lease_expired'
                AND NEW.state IN ('retry_pending', 'failed')
                AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id)
        ) THEN
            RAISE EXCEPTION 'invalid administrative email intent state transition'
                USING ERRCODE = '23514';
        END IF;
    ELSIF NOT token_cleanup_only AND (OLD.state <> 'submitted'
        OR NEW.token_finalized_at IS NOT DISTINCT FROM OLD.token_finalized_at) THEN
        RAISE EXCEPTION 'administrative email intent update has no permitted transition'
            USING ERRCODE = '23514';
    END IF;

    IF OLD.state = 'dispatching' AND NEW.state IN (
            'retry_pending', 'submitted', 'failed', 'dispatch_unknown'
        ) AND NEW.claim_id IS DISTINCT FROM OLD.claim_id THEN
        RAISE EXCEPTION 'administrative email intent completion must preserve its claim'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'submitted' AND NEW.state = 'submitted'
        AND NEW.claim_id IS DISTINCT FROM OLD.claim_id THEN
        RAISE EXCEPTION 'administrative email intent finalization must preserve its claim'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'dispatch_unknown' AND NEW.state = 'submitted'
        AND (NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
            OR NEW.next_attempt_at IS DISTINCT FROM OLD.next_attempt_at
            OR NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            OR NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id
            OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at
            OR NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
            OR NEW.token_finalized_at IS DISTINCT FROM OLD.token_finalized_at) THEN
        RAISE EXCEPTION 'late administrative email acknowledgement cannot change intent details'
            USING ERRCODE = '23514';
    END IF;
    IF OLD.state = 'dispatch_unknown' AND NEW.state IN ('retry_pending', 'failed')
        AND (OLD.last_error_category IS DISTINCT FROM 'lease_expired'
            OR NEW.claim_id IS DISTINCT FROM OLD.claim_id
            OR NEW.attempt_count IS DISTINCT FROM OLD.attempt_count
            OR NEW.next_attempt_at IS DISTINCT FROM OLD.next_attempt_at
            OR NEW.recovery_token_id IS DISTINCT FROM OLD.recovery_token_id
            OR NEW.verification_token_id IS DISTINCT FROM OLD.verification_token_id
            OR NEW.lease_expires_at IS DISTINCT FROM OLD.lease_expires_at
            OR NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
            OR NEW.token_finalized_at IS DISTINCT FROM OLD.token_finalized_at
            OR (NEW.state = 'retry_pending'
                AND (OLD.attempt_count >= 3
                    OR NEW.last_error_category IS DISTINCT FROM 'smtp_transient'))
            OR (NEW.state = 'failed'
                AND NEW.last_error_category IS DISTINCT FROM 'smtp_rejected'
                AND NEW.last_error_category IS DISTINCT FROM 'attempts_exhausted')
            OR (NEW.last_error_category IS NOT DISTINCT FROM 'attempts_exhausted'
                AND OLD.attempt_count < 3)) THEN
        RAISE EXCEPTION 'late administrative email rejection cannot change intent details'
            USING ERRCODE = '23514';
    END IF;

    IF token_cleanup_only THEN
        NEW.updated_at := now_at;
        RETURN NEW;
    ELSIF NEW.state = 'dispatching' AND NEW.state IS DISTINCT FROM OLD.state THEN
        IF OLD.attempt_count >= 3 OR OLD.next_attempt_at > now_at
            OR NEW.claim_id IS NULL
            OR NEW.claim_id = '00000000-0000-0000-0000-000000000000'::UUID
            OR NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id THEN
            RAISE EXCEPTION 'administrative email intent is not claimable'
                USING ERRCODE = '23514';
        END IF;
        NEW.attempt_count := OLD.attempt_count + 1;
        NEW.lease_expires_at := now_at + INTERVAL '120 seconds';
        NEW.submitted_at := NULL;
        NEW.token_finalized_at := NULL;
        NEW.last_error_category := NULL;
    ELSIF NEW.state = 'retry_pending' THEN
        IF (OLD.state <> 'dispatching'
                AND NOT (OLD.state = 'dispatch_unknown'
                    AND OLD.last_error_category IS NOT DISTINCT FROM 'lease_expired'
                    AND NEW.claim_id IS NOT DISTINCT FROM OLD.claim_id))
            OR OLD.attempt_count >= 3 THEN
            RAISE EXCEPTION 'administrative email intent retry limit reached'
                USING ERRCODE = '23514';
        END IF;
        NEW.lease_expires_at := NULL;
        NEW.next_attempt_at := now_at + CASE OLD.attempt_count
            WHEN 1 THEN INTERVAL '30 seconds'
            WHEN 2 THEN INTERVAL '120 seconds'
            ELSE INTERVAL '0 seconds'
        END;
    ELSIF NEW.state = 'submitted' AND OLD.state = 'dispatching' THEN
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := now_at;
        NEW.token_finalized_at := NULL;
    ELSIF NEW.state = 'submitted' AND OLD.state = 'dispatch_unknown' THEN
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := now_at;
        NEW.token_finalized_at := NULL;
        NEW.last_error_category := NULL;
    ELSIF NEW.state = 'submitted' AND OLD.state = 'submitted' THEN
        IF OLD.token_finalized_at IS NOT NULL OR NEW.token_finalized_at IS NULL THEN
            RAISE EXCEPTION 'administrative email token finalization is already complete'
                USING ERRCODE = '23514';
        END IF;
        NEW.claim_id := OLD.claim_id;
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := OLD.submitted_at;
        NEW.token_finalized_at := now_at;
    ELSE
        NEW.lease_expires_at := NULL;
        NEW.submitted_at := NULL;
        NEW.token_finalized_at := NULL;
        IF NEW.state = 'cancelled' THEN
            NEW.claim_id := NULL;
        END IF;
    END IF;

    NEW.updated_at := now_at;
    RETURN NEW;
END;
$$;


--
--

CREATE FUNCTION public.initialize_administrative_email_intent() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
    target_is_eligible BOOLEAN;
    token_is_valid BOOLEAN;
    now_at TIMESTAMPTZ := pg_catalog.clock_timestamp();
BEGIN
    IF NEW.state <> 'pending' THEN
        RAISE EXCEPTION 'administrative email intents must start pending'
            USING ERRCODE = '23514';
    END IF;

    IF NEW.kind = 'password_recovery' THEN
        SELECT account.status = 'active' AND account.password_hash IS NOT NULL
        INTO target_is_eligible
        FROM public.users AS account
        WHERE account.id = NEW.target_user_id
        FOR UPDATE;

        SELECT token.user_id = NEW.target_user_id
            AND token.used_at IS NULL
            AND token.expires_at > now_at
            AND EXISTS (
                SELECT 1 FROM public.password_reset_delivery_reservations AS reservation
                WHERE reservation.token_id = token.id
                    AND reservation.user_id = NEW.target_user_id
            )
        INTO token_is_valid
        FROM public.password_reset_tokens AS token
        WHERE token.id = NEW.recovery_token_id
        FOR UPDATE;
    ELSIF NEW.kind = 'email_verification' THEN
        SELECT account.status = 'active'
            AND account.password_hash IS NOT NULL
            AND account.email_verified_at IS NULL
        INTO target_is_eligible
        FROM public.users AS account
        WHERE account.id = NEW.target_user_id
        FOR UPDATE;

        SELECT token.user_id = NEW.target_user_id
            AND token.used_at IS NULL
            AND token.expires_at > now_at
            AND (token.locked_until IS NULL OR token.locked_until <= now_at)
            AND token.generation = (
                SELECT account.email_verification_generation
                FROM public.users AS account
                WHERE account.id = NEW.target_user_id
            )
        INTO token_is_valid
        FROM public.email_verification_tokens AS token
        WHERE token.id = NEW.verification_token_id
        FOR UPDATE;
    ELSE
        RAISE EXCEPTION 'unsupported administrative email intent kind'
            USING ERRCODE = '23514';
    END IF;

    IF target_is_eligible IS DISTINCT FROM TRUE OR token_is_valid IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'administrative email intent target or token is ineligible'
            USING ERRCODE = '23514';
    END IF;

    NEW.attempt_count := 0;
    NEW.next_attempt_at := now_at;
    NEW.claim_id := NULL;
    NEW.lease_expires_at := NULL;
    NEW.submitted_at := NULL;
    NEW.token_finalized_at := NULL;
    NEW.created_at := now_at;
    NEW.updated_at := now_at;
    NEW.last_error_category := NULL;
    RETURN NEW;
END;
$$;


--
--

CREATE FUNCTION public.invalidate_administrative_security_epoch() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
--

CREATE FUNCTION public.owner_password_hash_is_usable(candidate text) RETURNS boolean
    LANGUAGE plpgsql IMMUTABLE STRICT
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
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
$_$;


--
--

CREATE FUNCTION public.owner_provisioning_status(operation_id uuid) RETURNS TABLE(target_user_id uuid, event_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
    SELECT assignment.user_id, audit.event_id
    FROM public.owner_assignment AS assignment
    JOIN public.administrative_audit_events AS audit
        ON audit.event_id = assignment.audit_event_id
    WHERE audit.correlation_id = operation_id
        AND audit.target_user_id = assignment.user_id
        AND audit.action = 'owner_provisioned' AND audit.outcome = 'success';
$$;


--
--

CREATE FUNCTION public.protect_owner_user_identity() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
--

CREATE FUNCTION public.provision_owner(candidate_id uuid, operation_id uuid) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


--
--

CREATE FUNCTION public.reject_protected_rbac_history_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    RAISE EXCEPTION 'protected RBAC history is immutable'
        USING ERRCODE = '42501';
END;
$$;


--
--

CREATE FUNCTION public.set_administrative_audit_origin() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
    NEW.happened_at := statement_timestamp();
    NEW.database_session_user := SESSION_USER;
    RETURN NEW;
END;
$$;


--
--

CREATE FUNCTION public.validate_owner_assignment() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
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


SET default_tablespace = '';

SET default_table_access_method = heap;

--
--

CREATE TABLE public._sqlx_migrations (
    version bigint NOT NULL,
    description text NOT NULL,
    installed_on timestamp with time zone DEFAULT now() NOT NULL,
    success boolean NOT NULL,
    checksum bytea NOT NULL,
    execution_time bigint NOT NULL
);


--
--

CREATE TABLE public.administrative_action_proofs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    secret_hash text NOT NULL,
    actor_user_id uuid NOT NULL,
    actor_session_id uuid NOT NULL,
    target_user_id uuid NOT NULL,
    action text NOT NULL,
    parameters_digest bytea NOT NULL,
    target_state_digest bytea NOT NULL,
    administrative_security_epoch bigint CONSTRAINT administrative_action_proof_administrative_security_ep_not_null NOT NULL,
    primary_verified_at timestamp with time zone NOT NULL,
    totp_verified_at timestamp with time zone NOT NULL,
    confirmed_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    CONSTRAINT administrative_action_proofs_action_check CHECK ((action = ANY (ARRAY['suspend_account'::text, 'disable_account'::text, 'reactivate_account'::text, 'revoke_session'::text, 'send_password_recovery_email'::text, 'resend_email_verification'::text, 'change_role'::text]))),
    CONSTRAINT administrative_action_proofs_digest_check CHECK (((octet_length(parameters_digest) = 32) AND (octet_length(target_state_digest) = 32))),
    CONSTRAINT administrative_action_proofs_epoch_check CHECK ((administrative_security_epoch >= 0)),
    CONSTRAINT administrative_action_proofs_identity_check CHECK (((actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_session_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (target_user_id <> '00000000-0000-0000-0000-000000000000'::uuid))),
    CONSTRAINT administrative_action_proofs_secret_hash_check CHECK (((secret_hash COLLATE "C") ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT administrative_action_proofs_time_check CHECK (((primary_verified_at <= totp_verified_at) AND (totp_verified_at <= confirmed_at) AND (expires_at = (confirmed_at + '00:05:00'::interval)) AND ((consumed_at IS NULL) OR ((consumed_at >= confirmed_at) AND (consumed_at < expires_at)))))
);


--
--

CREATE TABLE public.administrative_audit_events (
    event_id uuid DEFAULT gen_random_uuid() NOT NULL,
    happened_at timestamp with time zone DEFAULT statement_timestamp() NOT NULL,
    actor_kind text NOT NULL,
    actor_user_id uuid,
    actor_session_id uuid,
    target_user_id uuid NOT NULL,
    action text NOT NULL,
    outcome text NOT NULL,
    reason text NOT NULL,
    before_role text,
    after_role text,
    correlation_id uuid NOT NULL,
    request_id uuid,
    database_session_user text DEFAULT SESSION_USER NOT NULL,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    actor_effective_role text,
    before_status text,
    after_status text,
    target_session_id uuid,
    before_session_state text,
    after_session_state text,
    CONSTRAINT administrative_audit_action_check CHECK ((action = ANY (ARRAY['owner_provisioned'::text, 'role_changed'::text, 'user_suspended'::text, 'user_disabled'::text, 'user_reactivated'::text, 'sessions_revoked'::text, 'administrative_recovery_dispatched'::text, 'email_verification_dispatched'::text, 'password_recovery_requested'::text, 'email_verification_requested'::text]))),
    CONSTRAINT administrative_audit_actor_identity_check CHECK ((((actor_kind = 'user'::text) AND (actor_user_id IS NOT NULL)) OR ((actor_kind = 'private_provisioner'::text) AND (actor_user_id IS NULL) AND (actor_session_id IS NULL)))),
    CONSTRAINT administrative_audit_actor_kind_check CHECK ((actor_kind = ANY (ARRAY['user'::text, 'private_provisioner'::text]))),
    CONSTRAINT administrative_audit_after_role_check CHECK ((after_role = ANY (ARRAY['user'::text, 'admin'::text, 'support'::text, 'owner'::text]))),
    CONSTRAINT administrative_audit_after_session_state_check CHECK ((after_session_state = ANY (ARRAY['live'::text, 'revoked'::text]))),
    CONSTRAINT administrative_audit_after_status_check CHECK ((after_status = ANY (ARRAY['active'::text, 'pending_verification'::text, 'disabled'::text, 'locked'::text, 'suspended'::text]))),
    CONSTRAINT administrative_audit_before_role_check CHECK ((before_role = ANY (ARRAY['user'::text, 'admin'::text, 'support'::text, 'owner'::text]))),
    CONSTRAINT administrative_audit_before_session_state_check CHECK ((before_session_state = ANY (ARRAY['live'::text, 'revoked'::text]))),
    CONSTRAINT administrative_audit_before_status_check CHECK ((before_status = ANY (ARRAY['active'::text, 'pending_verification'::text, 'disabled'::text, 'locked'::text, 'suspended'::text]))),
    CONSTRAINT administrative_audit_metadata_check CHECK ((metadata = '{}'::jsonb)),
    CONSTRAINT administrative_audit_outcome_check CHECK ((outcome = ANY (ARRAY['success'::text, 'denied'::text]))),
    CONSTRAINT administrative_audit_owner_provisioning_check CHECK (((action <> 'owner_provisioned'::text) OR (outcome <> 'success'::text) OR ((actor_kind = 'private_provisioner'::text) AND (reason = 'owner_provisioning'::text) AND (before_role IS NOT NULL) AND (before_role = 'user'::text) AND (after_role IS NOT NULL) AND (after_role = 'owner'::text)))),
    CONSTRAINT administrative_audit_reason_check CHECK ((reason = ANY (ARRAY['owner_provisioning'::text, 'role_assignment'::text, 'status_change'::text, 'session_revocation'::text, 'recovery_dispatch'::text, 'verification_dispatch'::text, 'unauthorized'::text, 'invalid_target'::text, 'invalid_state'::text, 'protected_owner'::text]))),
    CONSTRAINT administrative_audit_role_change_check CHECK (((action <> 'role_changed'::text) OR (outcome <> 'success'::text) OR ((actor_kind = 'user'::text) AND (reason = 'role_assignment'::text) AND (before_role IS NOT NULL) AND (after_role IS NOT NULL) AND (before_role = ANY (ARRAY['user'::text, 'admin'::text, 'support'::text])) AND (after_role = ANY (ARRAY['user'::text, 'admin'::text, 'support'::text])) AND (before_role <> after_role)))),
    CONSTRAINT administrative_audit_target_session_id_check CHECK ((target_session_id <> '00000000-0000-0000-0000-000000000000'::uuid))
);


--
--

CREATE TABLE public.administrative_email_intents (
    operation_id uuid NOT NULL,
    target_user_id uuid NOT NULL,
    kind text NOT NULL,
    recovery_token_id uuid,
    verification_token_id uuid,
    key_version smallint NOT NULL,
    nonce bytea NOT NULL,
    ciphertext bytea NOT NULL,
    message_id text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    attempt_count integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    claim_id uuid,
    lease_expires_at timestamp with time zone,
    submitted_at timestamp with time zone,
    token_finalized_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    updated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    last_error_category text,
    CONSTRAINT administrative_email_intents_attempt_count_check CHECK (((attempt_count >= 0) AND (attempt_count <= 3))),
    CONSTRAINT administrative_email_intents_ciphertext_check CHECK ((octet_length(ciphertext) >= 16)),
    CONSTRAINT administrative_email_intents_claim_shape_check CHECK ((((state = 'dispatching'::text) AND (claim_id IS NOT NULL) AND (claim_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (lease_expires_at IS NOT NULL)) OR ((state <> 'dispatching'::text) AND (lease_expires_at IS NULL)))),
    CONSTRAINT administrative_email_intents_finalization_shape_check CHECK (((token_finalized_at IS NULL) OR ((state = 'submitted'::text) AND (submitted_at IS NOT NULL)))),
    CONSTRAINT administrative_email_intents_identity_check CHECK (((operation_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (target_user_id <> '00000000-0000-0000-0000-000000000000'::uuid))),
    CONSTRAINT administrative_email_intents_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT administrative_email_intents_kind_check CHECK ((kind = ANY (ARRAY['password_recovery'::text, 'email_verification'::text]))),
    CONSTRAINT administrative_email_intents_last_error_category_check CHECK (((last_error_category IS NULL) OR ((char_length(last_error_category) >= 1) AND (char_length(last_error_category) <= 64) AND (last_error_category ~ '^[a-z0-9_]+$'::text)))),
    CONSTRAINT administrative_email_intents_message_id_check CHECK (((char_length(message_id) >= 1) AND (char_length(message_id) <= 255) AND (message_id = btrim(message_id)))),
    CONSTRAINT administrative_email_intents_nonce_check CHECK ((octet_length(nonce) = 12)),
    CONSTRAINT administrative_email_intents_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'retry_pending'::text, 'submitted'::text, 'failed'::text, 'dispatch_unknown'::text, 'cancelled'::text]))),
    CONSTRAINT administrative_email_intents_submission_shape_check CHECK ((((state = 'submitted'::text) AND (claim_id IS NOT NULL) AND (submitted_at IS NOT NULL)) OR ((state <> 'submitted'::text) AND (submitted_at IS NULL)))),
    CONSTRAINT administrative_email_intents_token_kind_check CHECK ((((recovery_token_id IS NULL) OR (kind = 'password_recovery'::text)) AND ((verification_token_id IS NULL) OR (kind = 'email_verification'::text)) AND (NOT ((recovery_token_id IS NOT NULL) AND (verification_token_id IS NOT NULL)))))
);


--
--

CREATE TABLE public.auth_challenges (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    challenge_type text DEFAULT 'totp'::text NOT NULL,
    failed_attempts integer DEFAULT 0 NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    primary_authentication_method text,
    primary_authentication_verified_at timestamp with time zone,
    administrative_security_epoch bigint,
    CONSTRAINT auth_challenges_administrative_security_epoch_nonnegative CHECK ((administrative_security_epoch >= 0)),
    CONSTRAINT auth_challenges_primary_authentication_method_check CHECK ((primary_authentication_method = ANY (ARRAY['password'::text, 'google'::text])))
);


--
--

CREATE TABLE public.email_change_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    new_email text NOT NULL,
    token_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.email_outbox (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    dedupe_key text NOT NULL,
    user_id uuid NOT NULL,
    token_id uuid NOT NULL,
    challenge_id uuid NOT NULL,
    key_version smallint NOT NULL,
    payload_nonce bytea NOT NULL,
    payload_ciphertext bytea NOT NULL,
    message_id text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    lease_expires_at timestamp with time zone,
    last_error_category text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    sent_at timestamp with time zone,
    CONSTRAINT email_outbox_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT email_outbox_key_version_check CHECK ((key_version > 0)),
    CONSTRAINT email_outbox_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'processing'::text, 'retry'::text, 'sent'::text, 'dead'::text])))
);


--
--

CREATE TABLE public.email_verification_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    token_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    failed_attempts integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    generation bigint DEFAULT 0 NOT NULL,
    CONSTRAINT email_verification_tokens_generation_check CHECK ((generation >= 0))
);


--
--

CREATE TABLE public.oauth_accounts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    provider text NOT NULL,
    provider_account_id text NOT NULL,
    provider_email text,
    provider_email_verified boolean,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.oauth_states (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    state_hash text NOT NULL,
    nonce text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    browser_proof_hash text NOT NULL,
    pkce_verifier_encrypted text NOT NULL
);


--
--

CREATE TABLE public.owner_assignment (
    singleton boolean DEFAULT true NOT NULL,
    user_id uuid NOT NULL,
    provisioned_at timestamp with time zone DEFAULT statement_timestamp() NOT NULL,
    audit_event_id uuid NOT NULL,
    CONSTRAINT owner_assignment_singleton_check CHECK (singleton)
);


--
--

CREATE TABLE public.password_reset_cycles (
    user_id uuid NOT NULL,
    confirmed_delivery_count integer DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.password_reset_delivery_reservations (
    token_id uuid NOT NULL,
    user_id uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.password_reset_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    token_hash text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.recovery_codes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    code_hash text NOT NULL,
    used_at timestamp with time zone,
    used_by_ip inet,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.refresh_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    session_id uuid NOT NULL,
    token_hash text NOT NULL,
    token_family_id uuid NOT NULL,
    previous_token_hash text,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    revoked_at timestamp with time zone,
    reuse_detected_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.registration_work (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    kind text NOT NULL,
    work_state text DEFAULT 'pending'::text NOT NULL,
    continuation_state text DEFAULT 'queued'::text NOT NULL,
    continuation_hash text,
    parent_continuation_hash text,
    proof_hash text NOT NULL,
    proof_attempts integer DEFAULT 0 NOT NULL,
    proof_locked_until timestamp with time zone,
    email text,
    password_hash text,
    first_name text,
    last_name text,
    user_id uuid,
    challenge_id uuid,
    token_id uuid,
    attempts integer DEFAULT 0 NOT NULL,
    available_at timestamp with time zone DEFAULT now() NOT NULL,
    lease_expires_at timestamp with time zone,
    last_error_category text,
    expires_at timestamp with time zone DEFAULT (now() + '24:00:00'::interval) NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT registration_work_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT registration_work_check CHECK ((((kind = 'register'::text) AND (continuation_hash IS NOT NULL)) OR ((kind = 'resend'::text) AND (parent_continuation_hash IS NOT NULL)))),
    CONSTRAINT registration_work_continuation_state_check CHECK ((continuation_state = ANY (ARRAY['queued'::text, 'real'::text, 'neutral'::text, 'expired'::text]))),
    CONSTRAINT registration_work_kind_check CHECK ((kind = ANY (ARRAY['register'::text, 'resend'::text]))),
    CONSTRAINT registration_work_proof_attempts_check CHECK ((proof_attempts >= 0)),
    CONSTRAINT registration_work_work_state_check CHECK ((work_state = ANY (ARRAY['pending'::text, 'processing'::text, 'retry'::text, 'done'::text, 'dead'::text])))
);


--
--

CREATE TABLE public.security_events (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid,
    session_id uuid,
    event_type text NOT NULL,
    ip_address inet,
    user_agent text,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.sensitive_oidc_reauth_transactions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    action text NOT NULL,
    oauth_account_id uuid NOT NULL,
    state_hash text NOT NULL,
    browser_proof_hash text NOT NULL,
    nonce text NOT NULL,
    pkce_verifier_encrypted text CONSTRAINT sensitive_oidc_reauth_transact_pkce_verifier_encrypted_not_null NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    administrative_target_user_id uuid,
    administrative_action text,
    administrative_parameters_digest bytea,
    administrative_target_state_digest bytea,
    administrative_security_epoch bigint,
    CONSTRAINT sensitive_oidc_administrative_binding_check CHECK ((((action = 'access_two_factor_management'::text) AND (administrative_target_user_id IS NULL) AND (administrative_action IS NULL) AND (administrative_parameters_digest IS NULL) AND (administrative_target_state_digest IS NULL) AND (administrative_security_epoch IS NULL)) OR ((action = 'administrative_action'::text) AND (administrative_target_user_id IS NOT NULL) AND (administrative_target_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (administrative_action IS NOT NULL) AND (administrative_action = ANY (ARRAY['suspend_account'::text, 'disable_account'::text, 'reactivate_account'::text, 'revoke_session'::text, 'send_password_recovery_email'::text, 'resend_email_verification'::text, 'change_role'::text])) AND (administrative_parameters_digest IS NOT NULL) AND (octet_length(administrative_parameters_digest) = 32) AND (administrative_target_state_digest IS NOT NULL) AND (octet_length(administrative_target_state_digest) = 32) AND (administrative_security_epoch IS NOT NULL) AND (administrative_security_epoch >= 0)))),
    CONSTRAINT sensitive_oidc_reauth_transactions_action_check CHECK ((action = ANY (ARRAY['access_two_factor_management'::text, 'administrative_action'::text])))
);


--
--

CREATE TABLE public.sensitive_reauth_challenges (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    action text NOT NULL,
    password_required boolean NOT NULL,
    password_verified_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    failed_attempts integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    password_proof_source_challenge_id uuid,
    visit_expires_at timestamp with time zone,
    access_granted_at timestamp with time zone,
    factor_recovery_code_id uuid,
    proof_method text DEFAULT 'local_password'::text NOT NULL,
    proof_verified_at timestamp with time zone,
    proof_source_challenge_id uuid,
    CONSTRAINT sensitive_reauth_challenges_access_grant_action_check CHECK (((access_granted_at IS NULL) OR (action = 'access_password_update'::text))),
    CONSTRAINT sensitive_reauth_challenges_action_check CHECK ((action = ANY (ARRAY['disable_two_factor'::text, 'regenerate_recovery_codes'::text, 'access_two_factor_management'::text, 'access_password_update'::text]))),
    CONSTRAINT sensitive_reauth_challenges_password_update_shape_check CHECK (((action <> 'access_password_update'::text) OR ((password_required = false) AND (password_verified_at IS NULL) AND (password_proof_source_challenge_id IS NULL) AND (visit_expires_at IS NULL)))),
    CONSTRAINT sensitive_reauth_challenges_proof_method_check CHECK ((proof_method = ANY (ARRAY['local_password'::text, 'google_oidc'::text]))),
    CONSTRAINT sensitive_reauth_challenges_proof_shape_check CHECK (((action = 'access_password_update'::text) OR ((proof_method = 'local_password'::text) AND (password_required = true) AND ((proof_verified_at IS NULL) OR (proof_verified_at = password_verified_at))) OR ((proof_method = 'google_oidc'::text) AND (password_required = false) AND (password_verified_at IS NULL)))),
    CONSTRAINT sensitive_reauth_challenges_recovery_reference_check CHECK (((factor_recovery_code_id IS NULL) OR ((action = 'access_password_update'::text) AND (access_granted_at IS NOT NULL)))),
    CONSTRAINT sensitive_reauth_challenges_visit_expires_action_check CHECK (((visit_expires_at IS NULL) OR (action = 'access_two_factor_management'::text)))
);


--
--

CREATE TABLE public.sessions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    user_agent text,
    ip_address inet,
    last_seen_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    primary_authentication_method text,
    primary_authentication_verified_at timestamp with time zone,
    second_factor_type text,
    second_factor_verified_at timestamp with time zone,
    administrative_security_epoch bigint,
    CONSTRAINT sessions_administrative_security_epoch_nonnegative CHECK ((administrative_security_epoch >= 0)),
    CONSTRAINT sessions_primary_authentication_method_check CHECK ((primary_authentication_method = ANY (ARRAY['password'::text, 'google'::text]))),
    CONSTRAINT sessions_second_factor_type_check CHECK ((second_factor_type = ANY (ARRAY['totp'::text, 'recovery_code'::text])))
);


--
--

CREATE TABLE public.two_factor_pending (
    user_id uuid NOT NULL,
    secret_encrypted text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.users (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email text NOT NULL,
    email_verified_at timestamp with time zone,
    password_hash text,
    name text,
    status text DEFAULT 'active'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    totp_secret_encrypted text,
    totp_enabled_at timestamp with time zone,
    first_name text,
    last_name text,
    email_verification_generation bigint DEFAULT 0 NOT NULL,
    role text DEFAULT 'user'::text NOT NULL,
    administrative_security_epoch bigint DEFAULT 0 NOT NULL,
    CONSTRAINT users_administrative_security_epoch_nonnegative CHECK ((administrative_security_epoch >= 0)),
    CONSTRAINT users_email_verification_generation_check CHECK ((email_verification_generation >= 0)),
    CONSTRAINT users_role_check CHECK ((role = ANY (ARRAY['user'::text, 'admin'::text, 'support'::text])))
);


--
--

ALTER TABLE ONLY public._sqlx_migrations
    ADD CONSTRAINT _sqlx_migrations_pkey PRIMARY KEY (version);


--
--

ALTER TABLE ONLY public.administrative_action_proofs
    ADD CONSTRAINT administrative_action_proofs_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.administrative_action_proofs
    ADD CONSTRAINT administrative_action_proofs_secret_hash_key UNIQUE (secret_hash);


--
--

ALTER TABLE public.administrative_audit_events
    ADD CONSTRAINT administrative_audit_actor_role_shape_check CHECK ((((actor_kind = 'user'::text) AND (actor_effective_role IS NOT NULL) AND (actor_effective_role = ANY (ARRAY['user'::text, 'support'::text, 'admin'::text, 'owner'::text]))) OR ((actor_kind = 'private_provisioner'::text) AND (actor_effective_role IS NULL)))) NOT VALID;


--
--

ALTER TABLE public.administrative_audit_events
    ADD CONSTRAINT administrative_audit_effect_shape_check CHECK (((outcome <> 'success'::text) OR
CASE action
    WHEN 'user_suspended'::text THEN ((before_status IS NOT NULL) AND (before_status = 'active'::text) AND (after_status IS NOT NULL) AND (after_status = 'suspended'::text) AND (target_session_id IS NULL) AND (before_session_state IS NULL) AND (after_session_state IS NULL))
    WHEN 'user_disabled'::text THEN ((before_status IS NOT NULL) AND (before_status = 'active'::text) AND (after_status IS NOT NULL) AND (after_status = 'disabled'::text) AND (target_session_id IS NULL) AND (before_session_state IS NULL) AND (after_session_state IS NULL))
    WHEN 'user_reactivated'::text THEN ((before_status IS NOT NULL) AND (before_status = ANY (ARRAY['disabled'::text, 'suspended'::text])) AND (after_status IS NOT NULL) AND (after_status = 'active'::text) AND (target_session_id IS NULL) AND (before_session_state IS NULL) AND (after_session_state IS NULL))
    WHEN 'sessions_revoked'::text THEN ((target_session_id IS NOT NULL) AND (before_session_state IS NOT NULL) AND (before_session_state = 'live'::text) AND (after_session_state IS NOT NULL) AND (after_session_state = 'revoked'::text) AND (before_status IS NULL) AND (after_status IS NULL))
    ELSE ((before_status IS NULL) AND (after_status IS NULL) AND (target_session_id IS NULL) AND (before_session_state IS NULL) AND (after_session_state IS NULL))
END)) NOT VALID;


--
--

ALTER TABLE ONLY public.administrative_audit_events
    ADD CONSTRAINT administrative_audit_events_pkey PRIMARY KEY (event_id);


--
--

ALTER TABLE public.administrative_audit_events
    ADD CONSTRAINT administrative_audit_success_actor_check CHECK (((outcome <> 'success'::text) OR (action = 'owner_provisioned'::text) OR ((actor_kind = 'user'::text) AND (actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_session_id IS NOT NULL) AND (actor_session_id <> '00000000-0000-0000-0000-000000000000'::uuid)))) NOT VALID;


--
--

ALTER TABLE ONLY public.administrative_email_intents
    ADD CONSTRAINT administrative_email_intents_message_id_key UNIQUE (message_id);


--
--

ALTER TABLE ONLY public.administrative_email_intents
    ADD CONSTRAINT administrative_email_intents_pkey PRIMARY KEY (operation_id);


--
--

ALTER TABLE ONLY public.auth_challenges
    ADD CONSTRAINT auth_challenges_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.email_change_tokens
    ADD CONSTRAINT email_change_tokens_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.email_outbox
    ADD CONSTRAINT email_outbox_dedupe_key_key UNIQUE (dedupe_key);


--
--

ALTER TABLE ONLY public.email_outbox
    ADD CONSTRAINT email_outbox_message_id_key UNIQUE (message_id);


--
--

ALTER TABLE ONLY public.email_outbox
    ADD CONSTRAINT email_outbox_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.email_verification_tokens
    ADD CONSTRAINT email_verification_tokens_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.oauth_accounts
    ADD CONSTRAINT oauth_accounts_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.oauth_accounts
    ADD CONSTRAINT oauth_accounts_provider_provider_account_id_key UNIQUE (provider, provider_account_id);


--
--

ALTER TABLE ONLY public.oauth_states
    ADD CONSTRAINT oauth_states_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.owner_assignment
    ADD CONSTRAINT owner_assignment_audit_event_id_key UNIQUE (audit_event_id);


--
--

ALTER TABLE ONLY public.owner_assignment
    ADD CONSTRAINT owner_assignment_pkey PRIMARY KEY (singleton);


--
--

ALTER TABLE ONLY public.owner_assignment
    ADD CONSTRAINT owner_assignment_user_id_key UNIQUE (user_id);


--
--

ALTER TABLE ONLY public.password_reset_cycles
    ADD CONSTRAINT password_reset_cycles_pkey PRIMARY KEY (user_id);


--
--

ALTER TABLE ONLY public.password_reset_delivery_reservations
    ADD CONSTRAINT password_reset_delivery_reservations_pkey PRIMARY KEY (token_id);


--
--

ALTER TABLE ONLY public.password_reset_tokens
    ADD CONSTRAINT password_reset_tokens_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.recovery_codes
    ADD CONSTRAINT recovery_codes_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash);


--
--

ALTER TABLE ONLY public.registration_work
    ADD CONSTRAINT registration_work_continuation_hash_key UNIQUE (continuation_hash);


--
--

ALTER TABLE ONLY public.registration_work
    ADD CONSTRAINT registration_work_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.sensitive_oidc_reauth_transactions
    ADD CONSTRAINT sensitive_oidc_reauth_transactions_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.sensitive_oidc_reauth_transactions
    ADD CONSTRAINT sensitive_oidc_reauth_transactions_state_hash_key UNIQUE (state_hash);


--
--

ALTER TABLE ONLY public.sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.two_factor_pending
    ADD CONSTRAINT two_factor_pending_pkey PRIMARY KEY (user_id);


--
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_email_key UNIQUE (email);


--
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
--

CREATE INDEX administrative_audit_events_correlation_id_idx ON public.administrative_audit_events USING btree (correlation_id);


--
--

CREATE INDEX administrative_audit_events_happened_at_idx ON public.administrative_audit_events USING btree (happened_at DESC, event_id);


--
--

CREATE INDEX administrative_audit_events_target_user_id_idx ON public.administrative_audit_events USING btree (target_user_id, happened_at DESC);


--
--

CREATE INDEX administrative_email_intents_claim_idx ON public.administrative_email_intents USING btree (next_attempt_at, created_at, operation_id) WHERE (state = ANY (ARRAY['pending'::text, 'retry_pending'::text]));


--
--

CREATE INDEX administrative_email_intents_failed_cleanup_idx ON public.administrative_email_intents USING btree (updated_at, operation_id) WHERE ((state = 'failed'::text) AND ((recovery_token_id IS NOT NULL) OR (verification_token_id IS NOT NULL)));


--
--

CREATE INDEX administrative_email_intents_finalize_idx ON public.administrative_email_intents USING btree (submitted_at, operation_id) WHERE ((state = 'submitted'::text) AND (token_finalized_at IS NULL));


--
--

CREATE INDEX administrative_email_intents_lease_idx ON public.administrative_email_intents USING btree (lease_expires_at, operation_id) WHERE (state = 'dispatching'::text);


--
--

CREATE INDEX auth_challenges_user_active_idx ON public.auth_challenges USING btree (user_id, used_at, expires_at);


--
--

CREATE INDEX auth_challenges_user_id_idx ON public.auth_challenges USING btree (user_id);


--
--

CREATE INDEX email_change_tokens_lookup_idx ON public.email_change_tokens USING btree (user_id, used_at, expires_at);


--
--

CREATE INDEX email_change_tokens_token_hash_idx ON public.email_change_tokens USING btree (token_hash);


--
--

CREATE INDEX email_change_tokens_user_id_idx ON public.email_change_tokens USING btree (user_id);


--
--

CREATE INDEX email_outbox_claim_idx ON public.email_outbox USING btree (available_at, created_at) WHERE (state = ANY (ARRAY['pending'::text, 'retry'::text, 'processing'::text]));


--
--

CREATE INDEX email_verification_tokens_lookup_idx ON public.email_verification_tokens USING btree (user_id, used_at, expires_at);


--
--

CREATE UNIQUE INDEX email_verification_tokens_user_generation_key ON public.email_verification_tokens USING btree (user_id, generation) WHERE (generation > 0);


--
--

CREATE INDEX email_verification_tokens_user_id_idx ON public.email_verification_tokens USING btree (user_id);


--
--

CREATE INDEX idx_reservations_user_id ON public.password_reset_delivery_reservations USING btree (user_id);


--
--

CREATE INDEX oauth_states_state_hash_idx ON public.oauth_states USING btree (state_hash);


--
--

CREATE INDEX password_reset_tokens_lookup_idx ON public.password_reset_tokens USING btree (user_id, used_at, expires_at);


--
--

CREATE INDEX password_reset_tokens_token_hash_idx ON public.password_reset_tokens USING btree (token_hash);


--
--

CREATE INDEX password_reset_tokens_user_id_idx ON public.password_reset_tokens USING btree (user_id);


--
--

CREATE INDEX recovery_codes_user_code_lookup_idx ON public.recovery_codes USING btree (user_id, used_at);


--
--

CREATE INDEX recovery_codes_user_id_idx ON public.recovery_codes USING btree (user_id);


--
--

CREATE INDEX refresh_tokens_session_id_idx ON public.refresh_tokens USING btree (session_id);


--
--

CREATE INDEX refresh_tokens_token_family_id_idx ON public.refresh_tokens USING btree (token_family_id);


--
--

CREATE INDEX registration_work_claim_idx ON public.registration_work USING btree (available_at, created_at) WHERE (work_state = ANY (ARRAY['pending'::text, 'retry'::text, 'processing'::text]));


--
--

CREATE INDEX registration_work_expiry_idx ON public.registration_work USING btree (expires_at) WHERE (work_state = ANY (ARRAY['done'::text, 'dead'::text]));


--
--

CREATE INDEX registration_work_parent_idx ON public.registration_work USING btree (parent_continuation_hash, created_at DESC) WHERE (kind = 'resend'::text);


--
--

CREATE INDEX security_events_created_at_idx ON public.security_events USING btree (created_at DESC);


--
--

CREATE INDEX security_events_session_id_idx ON public.security_events USING btree (session_id);


--
--

CREATE INDEX security_events_user_id_idx ON public.security_events USING btree (user_id);


--
--

CREATE INDEX sensitive_oidc_reauth_transactions_account_idx ON public.sensitive_oidc_reauth_transactions USING btree (oauth_account_id, used_at, expires_at);


--
--

CREATE INDEX sensitive_oidc_reauth_transactions_active_idx ON public.sensitive_oidc_reauth_transactions USING btree (user_id, session_id, expires_at) WHERE (used_at IS NULL);


--
--

CREATE INDEX sensitive_reauth_challenges_access_visit_generic_idx ON public.sensitive_reauth_challenges USING btree (user_id, session_id, visit_expires_at) WHERE ((action = 'access_two_factor_management'::text) AND (proof_method = ANY (ARRAY['local_password'::text, 'google_oidc'::text])) AND (proof_verified_at IS NOT NULL) AND (used_at IS NULL) AND (visit_expires_at IS NOT NULL));


--
--

CREATE INDEX sensitive_reauth_challenges_access_visit_idx ON public.sensitive_reauth_challenges USING btree (user_id, session_id, visit_expires_at) WHERE ((action = 'access_two_factor_management'::text) AND (password_required = true) AND (password_verified_at IS NOT NULL) AND (used_at IS NULL) AND (visit_expires_at IS NOT NULL));


--
--

CREATE INDEX sensitive_reauth_challenges_active_idx ON public.sensitive_reauth_challenges USING btree (user_id, session_id, action, used_at, expires_at);


--
--

CREATE INDEX sensitive_reauth_challenges_password_update_idx ON public.sensitive_reauth_challenges USING btree (user_id, session_id, used_at, expires_at) WHERE ((action = 'access_password_update'::text) AND (access_granted_at IS NOT NULL));


--
--

CREATE INDEX sensitive_reauth_challenges_proof_source_generic_idx ON public.sensitive_reauth_challenges USING btree (proof_source_challenge_id) WHERE (proof_source_challenge_id IS NOT NULL);


--
--

CREATE INDEX sensitive_reauth_challenges_proof_source_idx ON public.sensitive_reauth_challenges USING btree (password_proof_source_challenge_id) WHERE (password_proof_source_challenge_id IS NOT NULL);


--
--

CREATE INDEX sensitive_reauth_challenges_session_idx ON public.sensitive_reauth_challenges USING btree (session_id, used_at, expires_at);


--
--

CREATE INDEX sessions_user_id_idx ON public.sessions USING btree (user_id);


--
--

CREATE TRIGGER administrative_audit_immutable BEFORE DELETE OR UPDATE OR TRUNCATE ON public.administrative_audit_events FOR EACH STATEMENT EXECUTE FUNCTION public.reject_protected_rbac_history_change();


--
--

CREATE TRIGGER administrative_audit_origin BEFORE INSERT ON public.administrative_audit_events FOR EACH ROW EXECUTE FUNCTION public.set_administrative_audit_origin();


--
--

CREATE TRIGGER administrative_email_intents_advance BEFORE UPDATE ON public.administrative_email_intents FOR EACH ROW EXECUTE FUNCTION public.advance_administrative_email_intent();


--
--

CREATE TRIGGER administrative_email_intents_initialize BEFORE INSERT ON public.administrative_email_intents FOR EACH ROW EXECUTE FUNCTION public.initialize_administrative_email_intent();


--
--

CREATE TRIGGER owner_assignment_immutable BEFORE DELETE OR UPDATE OR TRUNCATE ON public.owner_assignment FOR EACH STATEMENT EXECUTE FUNCTION public.reject_protected_rbac_history_change();


--
--

CREATE TRIGGER owner_assignment_validate BEFORE INSERT ON public.owner_assignment FOR EACH ROW EXECUTE FUNCTION public.validate_owner_assignment();


--
--

CREATE TRIGGER users_invalidate_administrative_security_epoch BEFORE UPDATE OF password_hash, totp_secret_encrypted, totp_enabled_at, administrative_security_epoch ON public.users FOR EACH ROW EXECUTE FUNCTION public.invalidate_administrative_security_epoch();


--
--

CREATE TRIGGER users_protect_owner_identity BEFORE DELETE OR UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.protect_owner_user_identity();


--
--

ALTER TABLE ONLY public.administrative_email_intents
    ADD CONSTRAINT administrative_email_intents_operation_id_audit_fkey FOREIGN KEY (operation_id) REFERENCES public.administrative_audit_events(event_id) DEFERRABLE INITIALLY DEFERRED;


--
--

ALTER TABLE ONLY public.administrative_email_intents
    ADD CONSTRAINT administrative_email_intents_recovery_token_fkey FOREIGN KEY (recovery_token_id) REFERENCES public.password_reset_tokens(id) ON DELETE SET NULL;


--
--

ALTER TABLE ONLY public.administrative_email_intents
    ADD CONSTRAINT administrative_email_intents_verification_token_fkey FOREIGN KEY (verification_token_id) REFERENCES public.email_verification_tokens(id) ON DELETE SET NULL;


--
--

ALTER TABLE ONLY public.auth_challenges
    ADD CONSTRAINT auth_challenges_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.email_change_tokens
    ADD CONSTRAINT email_change_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.email_outbox
    ADD CONSTRAINT email_outbox_challenge_id_fkey FOREIGN KEY (challenge_id) REFERENCES public.auth_challenges(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.email_outbox
    ADD CONSTRAINT email_outbox_token_id_fkey FOREIGN KEY (token_id) REFERENCES public.email_verification_tokens(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.email_outbox
    ADD CONSTRAINT email_outbox_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.email_verification_tokens
    ADD CONSTRAINT email_verification_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.oauth_accounts
    ADD CONSTRAINT oauth_accounts_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.owner_assignment
    ADD CONSTRAINT owner_assignment_audit_event_id_fkey FOREIGN KEY (audit_event_id) REFERENCES public.administrative_audit_events(event_id) ON UPDATE RESTRICT ON DELETE RESTRICT;


--
--

ALTER TABLE ONLY public.owner_assignment
    ADD CONSTRAINT owner_assignment_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON UPDATE RESTRICT ON DELETE RESTRICT;


--
--

ALTER TABLE ONLY public.password_reset_cycles
    ADD CONSTRAINT password_reset_cycles_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.password_reset_delivery_reservations
    ADD CONSTRAINT password_reset_delivery_reservations_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.password_reset_tokens
    ADD CONSTRAINT password_reset_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.recovery_codes
    ADD CONSTRAINT recovery_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.refresh_tokens
    ADD CONSTRAINT refresh_tokens_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.sessions(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.registration_work
    ADD CONSTRAINT registration_work_challenge_id_fkey FOREIGN KEY (challenge_id) REFERENCES public.auth_challenges(id) ON DELETE SET NULL;


--
--

ALTER TABLE ONLY public.registration_work
    ADD CONSTRAINT registration_work_token_id_fkey FOREIGN KEY (token_id) REFERENCES public.email_verification_tokens(id) ON DELETE SET NULL;


--
--

ALTER TABLE ONLY public.registration_work
    ADD CONSTRAINT registration_work_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.sessions(id) ON DELETE SET NULL;


--
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
--

ALTER TABLE ONLY public.sensitive_oidc_reauth_transactions
    ADD CONSTRAINT sensitive_oidc_reauth_transactions_oauth_account_id_fkey FOREIGN KEY (oauth_account_id) REFERENCES public.oauth_accounts(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sensitive_oidc_reauth_transactions
    ADD CONSTRAINT sensitive_oidc_reauth_transactions_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.sessions(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sensitive_oidc_reauth_transactions
    ADD CONSTRAINT sensitive_oidc_reauth_transactions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_factor_recovery_code_id_fkey FOREIGN KEY (factor_recovery_code_id) REFERENCES public.recovery_codes(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_password_proof_source_challeng_fkey FOREIGN KEY (password_proof_source_challenge_id) REFERENCES public.sensitive_reauth_challenges(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_proof_source_challenge_id_fkey FOREIGN KEY (proof_source_challenge_id) REFERENCES public.sensitive_reauth_challenges(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_session_id_fkey FOREIGN KEY (session_id) REFERENCES public.sessions(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.sessions
    ADD CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
--

ALTER TABLE ONLY public.two_factor_pending
    ADD CONSTRAINT two_factor_pending_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--
