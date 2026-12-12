#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_root/scripts/database-schema-bootstrap"
test_root="$(mktemp -d /tmp/atlas-schema-lexer-test.XXXXXX)"
trap 'rm -rf -- "$test_root"' EXIT

accepted() {
    local sql="$1"
    printf '%s\n' "$sql" > "$test_root/input.sql"
    if ! assert_no_top_level_data "$test_root/input.sql" >/dev/null 2>&1; then
        printf 'Expected schema-only input to pass\n' >&2
        exit 1
    fi
}

rejected() {
    local sql="$1"
    printf '%s\n' "$sql" > "$test_root/input.sql"
    if assert_no_top_level_data "$test_root/input.sql" >/dev/null 2>&1; then
        printf 'Expected data-loading or unsupported input to fail\n' >&2
        exit 1
    fi
}

accepted 'SET standard_conforming_strings = on; CREATE TABLE public.a (id int);'
accepted "SELECT pg_catalog.set_config('search_path', '', false);"
accepted 'CREATE FUNCTION public.f() RETURNS void LANGUAGE plpgsql AS $body$ BEGIN INSERT INTO public.a VALUES (1); UPDATE public.a SET id=2; END $body$;'
accepted 'CREATE OR REPLACE FUNCTION public.f() RETURNS text LANGUAGE sql AS $$ SELECT '\''INSERT INTO example; DELETE FROM example'\'' $$;'
accepted '/* INSERT INTO example VALUES (1); /* nested comment */ */ CREATE TABLE a (note text);'
accepted 'CREATE TABLE a (note text DEFAULT E'\''semicolon; escaped quote\'\'' still string'\'');'
accepted 'ALTER TABLE public.administrative_audit_events ADD CONSTRAINT actor_role_check CHECK (((actor_kind = '\''user'\''::text) AND (actor_effective_role = ANY (ARRAY['\''admin'\''::text, '\''owner'\''::text])))) NOT VALID;'
accepted 'ALTER TABLE "public"."audit events" ADD CONSTRAINT "role check" CHECK (("actor kind" = '\''quoted ); text'\''::text)) NOT VALID;'
accepted 'ALTER TABLE ONLY public.a ADD CONSTRAINT a_check CHECK ((id > 0));'
accepted 'ALTER TABLE ONLY public.a ADD CONSTRAINT a_key UNIQUE (id, other_id);'
accepted 'ALTER TABLE ONLY public.a ADD CONSTRAINT a_fk FOREIGN KEY (id) REFERENCES public.b(id) ON DELETE CASCADE;'
for statement in \
    'INSERT INTO public.a VALUES (1);' \
    'COPY public.a FROM stdin;' \
    'UPDATE public.a SET id=1;' \
    'DELETE FROM public.a;' \
    'TRUNCATE public.a;' \
    'MERGE INTO public.a USING public.b ON true WHEN MATCHED THEN DELETE;' \
    'WITH x AS (SELECT 1) INSERT INTO public.a SELECT * FROM x;' \
    'WITH x AS (DELETE FROM public.a RETURNING id) SELECT * FROM x;' \
    'DO $$ BEGIN INSERT INTO public.a VALUES (1); END $$;' \
    'CALL public.load_data();' \
    'EXPLAIN ANALYZE INSERT INTO public.a VALUES (1);' \
    'PREPARE p AS DELETE FROM public.a;' \
    'EXECUTE p;' \
    'CREATE TABLE public.a AS SELECT public.load_data();' \
    'ALTER TABLE public.a ADD CONSTRAINT a_check CHECK ((id > 0));' \
    'ALTER TABLE public.a ADD CONSTRAINT a_check CHECK ((id > 0)) NOT VALID, DROP COLUMN id;' \
    'ALTER TABLE public.a ADD CONSTRAINT a_check CHECK ((id > 0)) NOT VALID, ADD CONSTRAINT other CHECK (true) NOT VALID;' \
    'ALTER TABLE ONLY public.a ADD CONSTRAINT a_check CHECK ((id > 0)) NOT VALID, DISABLE TRIGGER ALL;' \
    'ALTER TABLE ONLY public.a ADD CONSTRAINT a_key PRIMARY KEY (id), DROP COLUMN other_id;' \
    'ALTER TABLE public.a ADD CONSTRAINT a_check CHECK (((id > 0)) NOT VALID;' \
    'ALTER TABLE public.a ADD CONSTRAINT a_check CHECK ((id > 0))) NOT VALID;' \
    'ALTER TABLE public.a ADD CONSTRAINT a_check CHECK (id > 0) NOT VALID SELECT public.load_data();' \
    'ALTER TABLE public.a ADD CONSTRAINT a_check CHECK (id > 0) NOT VALID; INSERT INTO public.a VALUES (1);' \
    'ALTER TABLE ONLY public.a ALTER COLUMN id SET DEFAULT 1, ADD CONSTRAINT a_key PRIMARY KEY (id);' \
    'VALUES (public.load_data());' \
    '\\i /tmp/untrusted.sql' \
    'SELECT public.load_data();' \
    "SELECT pg_catalog.set_config('some_setting', 'insecure', false);" \
    'SET standard_conforming_strings = off;' \
    'CREATE TABLE public.a (id int); /* nested /* unclosed */' \
    'CREATE FUNCTION public.f() RETURNS void AS $body$ BEGIN INSERT INTO public.a VALUES (1);'; do
    rejected "$statement"
done
rejected $'-- harmless comment\nCREATE FUNCTION f() RETURNS void AS $$ BEGIN NULL; END $$;\nINSERT INTO public.a VALUES (1);'
rejected "SELECT pg_catalog.set_config('search_path', '', false); /* comment */ DELETE FROM public.a;"
printf 'Schema-only SQL scanner checks passed.\n'
