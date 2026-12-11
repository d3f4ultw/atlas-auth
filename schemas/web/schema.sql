-- GENERATED FILE: database-schema-bootstrap; DO NOT EDIT.
-- PostgreSQL: 19
-- Dump source PostgreSQL: 19
-- Dump client PostgreSQL: 19
-- Fingerprint format: repository-relative-sha256-v1
-- Source migration fingerprint: 8e1ac378c094fa090d09f12a6e8812871aa31b7b624c616aa76579a6bd511ce3
-- Migration versions: 000_create_web_schema_migrations,001_create_app_user_profiles,002_create_user_preferences,003_alter_user_preferences_defaults,004_create_two_factor_bootstrap_diagnostics,005_drop_two_factor_bootstrap_diagnostics
-- Snapshot contains schema definitions only; migration-history rows are omitted.
--
-- PostgreSQL database dump
--


-- Dumped from database version 19.0 (Debian 19.0-1.pgdg13+1)
-- Dumped by pg_dump version 19.0 (Debian 19.0-1.pgdg13+1)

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

-- *not* creating schema, since initdb creates it


SET default_tablespace = '';

SET default_table_access_method = heap;

--
--

CREATE TABLE public.app_user_profiles (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    auth_user_id uuid NOT NULL,
    display_name text,
    avatar_url text,
    bio text,
    onboarding_completed boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.user_preferences (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    auth_user_id uuid NOT NULL,
    theme text DEFAULT 'system'::text NOT NULL,
    locale text DEFAULT 'en'::text NOT NULL,
    timezone text DEFAULT 'auto'::text NOT NULL,
    email_notifications boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

CREATE TABLE public.web_schema_migrations (
    version text NOT NULL,
    name text NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL
);


--
--

ALTER TABLE ONLY public.app_user_profiles
    ADD CONSTRAINT app_user_profiles_auth_user_id_key UNIQUE (auth_user_id);


--
--

ALTER TABLE ONLY public.app_user_profiles
    ADD CONSTRAINT app_user_profiles_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.user_preferences
    ADD CONSTRAINT user_preferences_auth_user_id_key UNIQUE (auth_user_id);


--
--

ALTER TABLE ONLY public.user_preferences
    ADD CONSTRAINT user_preferences_pkey PRIMARY KEY (id);


--
--

ALTER TABLE ONLY public.web_schema_migrations
    ADD CONSTRAINT web_schema_migrations_pkey PRIMARY KEY (version);


--
--

CREATE INDEX idx_app_user_profiles_auth_user_id ON public.app_user_profiles USING btree (auth_user_id);


--
--

CREATE INDEX idx_user_preferences_auth_user_id ON public.user_preferences USING btree (auth_user_id);


--
-- PostgreSQL database dump complete
--
