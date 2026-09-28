-- GENERATED FILE: database-schema-bootstrap; DO NOT EDIT.
-- PostgreSQL: 16
-- Source migration fingerprint: 6dde7b94e0744225dbdfdac8d665edb6bcc01e6d5e0a648ee5d17418238e31aa
-- Migration versions: 20250708120001_core_auth_schema,20250708120002_password_reset_tokens,20250708120003_oauth_states,20250709000001_totp_columns,20250709000002_recovery_codes,20250709000003_auth_challenges,20250709000004_two_factor_pending,20250716000001_email_change_tokens,20250720000001_email_verification_tokens,20260701000001_password_reset_cycles,20260701000002_password_reset_delivery_reservations,20260903000001_split_user_name,20260905000001_sensitive_reauth_challenges,20260906000001_sensitive_reauth_page_access,20260906000002_sensitive_reauth_proof_lineage,20260906000003_sensitive_reauth_visit_state,20260908000001_password_update_access_grant,20260914000001_oauth_browser_binding,20260914000002_oauth_pkce_verifier,20260918000001_sensitive_google_oidc_reauth,20260922000001_registration_work_outbox,20260923000001_email_verification_generation
-- Snapshot contains schema definitions only; migration-history rows are omitted.
--
-- PostgreSQL database dump
--


-- Dumped from database version 16.15 (Debian 16.15-1.pgdg12+2)
-- Dumped by pg_dump version 16.15 (Debian 16.15-1.pgdg12+2)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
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

CREATE TABLE public.auth_challenges (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    user_id uuid NOT NULL,
    challenge_type text DEFAULT 'totp'::text NOT NULL,
    failed_attempts integer DEFAULT 0 NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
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
    pkce_verifier_encrypted text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    CONSTRAINT sensitive_oidc_reauth_transactions_action_check CHECK ((action = 'access_two_factor_management'::text))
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
    created_at timestamp with time zone DEFAULT now() NOT NULL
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
    CONSTRAINT users_email_verification_generation_check CHECK ((email_verification_generation >= 0))
);


--
--

ALTER TABLE ONLY public._sqlx_migrations
    ADD CONSTRAINT _sqlx_migrations_pkey PRIMARY KEY (version);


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
