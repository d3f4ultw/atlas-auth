#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$repo_root/scripts/database-schema-bootstrap"
test_root="$(mktemp -d /tmp/atlas-schema-lexer-test.XXXXXX)"
trap 'cleanup; rm -rf -- "$test_root"' EXIT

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

assert_no_sensitive_output() {
    local output_directory="$1" file_name file marker grep_status
    local -a required_capture_names=(stdout stderr)
    local -a optional_capture_names=(
        preflight.env pnpm.env timeout.args cargo.env
        runtime-secret.stdout runtime-secret.stderr runtime-secret.outcome
    )
    shift
    for file_name in "${required_capture_names[@]}"; do
        file="$output_directory/$file_name"
        if [[ ! -f "$file" || -L "$file" || ! -r "$file" ]]; then
            printf 'Required output capture is missing or unreadable: %s\n' "$file_name" >&2
            return 1
        fi
    done
    for file_name in "${optional_capture_names[@]}"; do
        file="$output_directory/$file_name"
        if [[ ! -e "$file" && ! -L "$file" ]]; then
            continue
        fi
        if [[ ! -f "$file" || -L "$file" || ! -r "$file" ]]; then
            printf 'Optional capture is present but unreadable: %s\n' "$file_name" >&2
            return 1
        fi
    done
    for file_name in "${required_capture_names[@]}" "${optional_capture_names[@]}"; do
        file="$output_directory/$file_name"
        [[ -f "$file" ]] || continue
        for marker in synthetic-test-value postgresql:// "$@"; do
            [[ -n "$marker" ]] || continue
            if grep -Fq -- "$marker" "$file" 2>/dev/null; then
                printf 'Sensitive test marker found in %s\n' "$file_name" >&2
                return 1
            else
                grep_status=$?
                [[ "$grep_status" -eq 1 ]] || {
                    printf 'Could not inspect %s for sensitive test markers\n' "$file_name" >&2
                    return 1
                }
            fi
        done
    done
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

# Exercise native migration boundaries with isolated command doubles
test_bin="$test_root/bin"
mkdir -m 700 -- "$test_bin"

cat > "$test_bin/timeout" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
{
    printf 'argc=%s\n' "$#"
    printf 'arg=%s\n' "$@"
} > "$TEST_CAPTURE_DIR/timeout.args"
[[ "$#" -ge 2 ]] || exit 90
case "$1" in 120s|300s) ;; *) exit 91 ;; esac
shift
exec "$@"
SH

cat > "$test_bin/pnpm" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
{
    printf 'argc=%s\n' "$#"
    printf 'arg=%s\n' "$@"
    printf 'APP_ENV=%s\n' "${APP_ENV-<unset>}"
    printf 'NUXT_APP_ENV=%s\n' "${NUXT_APP_ENV-<unset>}"
    printf 'NODE_ENV=%s\n' "${NODE_ENV-<unset>}"
    printf 'COREPACK_ENABLE_NETWORK=%s\n' "${COREPACK_ENABLE_NETWORK-<unset>}"
    if [[ -n "${NUXT_WEB_DB_URL+x}" ]]; then
        printf 'NUXT_WEB_DB_URL_PRESENT=true\n'
    else
        printf 'NUXT_WEB_DB_URL_PRESENT=false\n'
    fi
} > "$TEST_CAPTURE_DIR/pnpm.env"
[[ "$#" -eq 4 ]] || exit 92
[[ "$1" == --filter && "$2" == web && "$3" == run && "$4" == db:migrate ]] || exit 93
[[ -n "${NUXT_WEB_DB_URL-}" ]] || exit 96
reader_status=0
node --input-type=module - <<'NODE' \
    > "$TEST_CAPTURE_DIR/runtime-secret.stdout" \
    2> "$TEST_CAPTURE_DIR/runtime-secret.stderr" || reader_status=$?
import { writeFile } from 'node:fs/promises'
import { pathToFileURL } from 'node:url'

const { RuntimeSecretError, readRuntimeSecret } = await import(
  pathToFileURL(process.env.SECRET_READER_MODULE).href,
)
const resultPath = `${process.env.TEST_CAPTURE_DIR}/runtime-secret.outcome`
const expectedRejection = 'RuntimeSecretError:Invalid runtime secret configuration for NUXT_WEB_DB_URL'

try {
  const value = readRuntimeSecret('NUXT_WEB_DB_URL', { required: true })
  if (typeof value !== 'string' || value.length === 0) {
    await writeFile(resultPath, 'invalid-reader-success\n', { mode: 0o600 })
    process.exitCode = 97
  } else {
    await writeFile(resultPath, 'accepted\n', { mode: 0o600 })
  }
} catch (error) {
  if (
    error instanceof RuntimeSecretError
    && error.message === 'Invalid runtime secret configuration for NUXT_WEB_DB_URL'
  ) {
    await writeFile(resultPath, `${expectedRejection}\n`, { mode: 0o600 })
    process.exitCode = 98
  } else {
    await writeFile(resultPath, 'unexpected-reader-error\n', { mode: 0o600 })
    process.exitCode = 99
  }
}
NODE
case "$reader_status" in
    0) grep -Fxq 'accepted' "$TEST_CAPTURE_DIR/runtime-secret.outcome" || exit 97 ;;
    98)
        grep -Fxq 'RuntimeSecretError:Invalid runtime secret configuration for NUXT_WEB_DB_URL' \
            "$TEST_CAPTURE_DIR/runtime-secret.outcome" || exit 98
        exit 98
        ;;
    *) exit 99 ;;
esac
[[ "${APP_ENV-}" == development ]] || exit 94
[[ "${COREPACK_ENABLE_NETWORK-}" == 0 ]] || exit 95
SH

cat > "$test_bin/cargo" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
{
    printf 'argc=%s\n' "$#"
    printf 'arg=%s\n' "$@"
    printf 'APP_ENV=%s\n' "${APP_ENV-<unset>}"
    if [[ -n "${DATABASE_URL+x}" ]]; then
        printf 'DATABASE_URL_PRESENT=true\n'
    else
        printf 'DATABASE_URL_PRESENT=false\n'
    fi
    if [[ -n "${NUXT_WEB_DB_URL+x}" ]]; then
        printf 'NUXT_WEB_DB_URL_PRESENT=true\n'
    else
        printf 'NUXT_WEB_DB_URL_PRESENT=false\n'
    fi
} > "$TEST_CAPTURE_DIR/cargo.env"
[[ "$#" -eq 7 ]] || exit 99
[[ "$1" == run && "$2" == --offline && "$3" == --quiet ]] || exit 100
[[ "$4" == --manifest-path && "$5" == apps/api/Cargo.toml ]] || exit 101
[[ "$6" == --bin && "$7" == api-db-migrate ]] || exit 102
[[ "${APP_ENV-}" == development ]] || exit 103
[[ -n "${DATABASE_URL-}" ]] || exit 104
[[ -z "${NUXT_WEB_DB_URL+x}" ]] || exit 105
SH

chmod 700 "$test_bin/timeout" "$test_bin/pnpm" "$test_bin/cargo"

run_web_case() {
    local case_id="$1" expected_status="$2" capture_dir="$test_root/$1" status assignment selector_value=''
    shift 2
    mkdir -m 700 -- "$capture_dir"

    if env -i \
        "PATH=$test_bin:$PATH" \
        "HOME=${HOME:-/tmp}" \
        "BOOTSTRAP=$repo_root/scripts/database-schema-bootstrap" \
        "SECRET_READER_MODULE=$repo_root/apps/web/server/utils/runtime-secret.mjs" \
        "TEST_CAPTURE_DIR=$capture_dir" \
        PGHOST=127.0.0.1 \
        PGPORT=55432 \
        PGUSER=aa_rbac_test \
        PGPASSWORD=synthetic-test-value \
        PGDATABASE=aa_rbac_web_test \
        PGOPTIONS= \
        "$@" \
        bash --noprofile --norc -c '
            set -euo pipefail
            source "$BOOTSTRAP"
            native_preflight() {
                : > "$TEST_CAPTURE_DIR/native-preflight-reached"
                {
                    printf "APP_ENV=%s\n" "${APP_ENV-<unset>}"
                    printf "NUXT_APP_ENV=%s\n" "${NUXT_APP_ENV-<unset>}"
                    printf "NODE_ENV=%s\n" "${NODE_ENV-<unset>}"
                } > "$TEST_CAPTURE_DIR/preflight.env"
                native_run_migrations web
                exit 0
            }
            native_workflow validate-fresh web
        ' > "$capture_dir/stdout" 2> "$capture_dir/stderr"; then
        status=0
    else
        status=$?
    fi

    if [[ "$expected_status" == 0 ]]; then
        [[ "$status" -eq 0 ]] || {
            printf 'Expected %s to succeed, received status %s\n' "$case_id" "$status" >&2
            return 1
        }
        [[ -f "$capture_dir/native-preflight-reached" && -f "$capture_dir/pnpm.env" ]] || {
            printf 'Expected %s to reach the migration double\n' "$case_id" >&2
            return 1
        }
        grep -Fxq 'arg=--filter' "$capture_dir/pnpm.env"
        grep -Fxq 'argc=4' "$capture_dir/pnpm.env"
        grep -Fxq 'arg=web' "$capture_dir/pnpm.env"
        grep -Fxq 'arg=run' "$capture_dir/pnpm.env"
        grep -Fxq 'arg=db:migrate' "$capture_dir/pnpm.env"
        grep -Fxq 'APP_ENV=development' "$capture_dir/pnpm.env"
        grep -Fxq 'COREPACK_ENABLE_NETWORK=0' "$capture_dir/pnpm.env"
        grep -Fxq 'NUXT_WEB_DB_URL_PRESENT=true' "$capture_dir/pnpm.env"
        grep -Fxq 'accepted' "$capture_dir/runtime-secret.outcome"
        grep -Fxq 'argc=6' "$capture_dir/timeout.args"
        grep -Fxq 'arg=120s' "$capture_dir/timeout.args"
        grep -Fxq 'arg=pnpm' "$capture_dir/timeout.args"
        grep -Fxq 'arg=--filter' "$capture_dir/timeout.args"
        grep -Fxq 'arg=web' "$capture_dir/timeout.args"
        grep -Fxq 'arg=run' "$capture_dir/timeout.args"
        grep -Fxq 'arg=db:migrate' "$capture_dir/timeout.args"
    else
        [[ "$status" -ne 0 ]] || {
            printf 'Expected %s to reject its environment\n' "$case_id" >&2
            return 1
        }
        [[ ! -e "$capture_dir/native-preflight-reached" && ! -e "$capture_dir/pnpm.env" && ! -e "$capture_dir/timeout.args" ]] || {
            printf 'Expected %s to reject before preflight or migration\n' "$case_id" >&2
            return 1
        }
        local selector_name invalid_selector expected_error
        invalid_selector=''
        for selector_name in APP_ENV NUXT_APP_ENV NODE_ENV; do
            for assignment in "$@"; do
                if [[ "$assignment" == "$selector_name="* ]]; then
                    selector_value="${assignment#*=}"
                    if [[ "$selector_value" != development ]]; then
                        invalid_selector="$selector_name"
                        break 2
                    fi
                fi
            done
        done
        [[ -n "$invalid_selector" ]] || {
            printf 'Could not identify the rejected selector for %s\n' "$case_id" >&2
            return 1
        }
        expected_error="ERROR: native Web workflows reject $invalid_selector unless it is development"
        [[ "$(cat "$capture_dir/stderr")" == "$expected_error" && ! -s "$capture_dir/stdout" ]] || {
            printf 'Expected a generic rejection for %s without selector values\n' "$case_id" >&2
            return 1
        }
        if [[ -n "$selector_value" ]] \
            && grep -Fq -- "$selector_value" "$capture_dir/stdout" "$capture_dir/stderr"; then
            printf 'Rejected selector value leaked for %s\n' "$case_id" >&2
            return 1
        fi
    fi
    assert_no_sensitive_output "$capture_dir" "$selector_value"
}

run_web_case T01 0
grep -Fxq 'APP_ENV=<unset>' "$test_root/T01/preflight.env"
grep -Fxq 'NUXT_APP_ENV=<unset>' "$test_root/T01/preflight.env"
grep -Fxq 'NODE_ENV=<unset>' "$test_root/T01/preflight.env"
printf 'PASS T01 selectors absent; Web migration received development context.\n'

run_web_case T02-app 0 APP_ENV=development
run_web_case T02-nuxt 0 NUXT_APP_ENV=development
run_web_case T02-node 0 NODE_ENV=development
run_web_case T02-all 0 APP_ENV=development NUXT_APP_ENV=development NODE_ENV=development
grep -Fxq 'NUXT_APP_ENV=development' "$test_root/T02-nuxt/pnpm.env"
grep -Fxq 'NODE_ENV=development' "$test_root/T02-node/pnpm.env"
grep -Fxq 'NUXT_APP_ENV=development' "$test_root/T02-all/pnpm.env"
grep -Fxq 'NODE_ENV=development' "$test_root/T02-all/pnpm.env"
printf 'PASS T02 explicit development selectors accepted.\n'

run_web_case T03 1 APP_ENV=production
printf 'PASS T03 APP_ENV=production rejected before preflight.\n'

run_web_case T04-nuxt 1 NUXT_APP_ENV=production
run_web_case T04-node 1 NODE_ENV=production
printf 'PASS T04 NUXT_APP_ENV and NODE_ENV production rejected before preflight.\n'

run_web_case T05-conflict 1 APP_ENV=development NUXT_APP_ENV=production
run_web_case T05-empty-app 1 APP_ENV=
run_web_case T05-empty-nuxt 1 NUXT_APP_ENV=
run_web_case T05-empty-node 1 NODE_ENV=
run_web_case T05-unsupported 1 NODE_ENV=synthetic-selector-sentinel
printf 'PASS T05 conflicting, empty, and unsupported selectors rejected before preflight.\n'

T06_direct_value='synthetic-direct-url'
T06_file_path='/tmp/atlas-web-secret-test-only'
T06_output="$(env -i \
    "PATH=$PATH" \
    "HOME=${HOME:-/tmp}" \
    "SECRET_READER_MODULE=$repo_root/apps/web/server/utils/runtime-secret.mjs" \
    "APP_ENV=development" \
    "NUXT_WEB_DB_URL=$T06_direct_value" \
    "NUXT_WEB_DB_URL_FILE=$T06_file_path" \
    node --input-type=module - 2>&1 <<'NODE'
import { pathToFileURL } from 'node:url'

const { readRuntimeSecret, RuntimeSecretError } = await import(
  pathToFileURL(process.env.SECRET_READER_MODULE).href,
)

try {
  readRuntimeSecret('NUXT_WEB_DB_URL', { required: true })
  process.stderr.write('T06 expected dual configuration rejection\n')
  process.exit(1)
} catch (error) {
  if (!(error instanceof RuntimeSecretError)
      || error.message !== 'Invalid runtime secret configuration for NUXT_WEB_DB_URL') {
    process.stderr.write('T06 unexpected runtime secret result\n')
    process.exit(1)
  }
  process.stdout.write('T06 actual runtime reader rejected dual configuration\n')
}
NODE
)" || {
    printf 'Expected T06 runtime secret reader to reject dual configuration\n' >&2
    exit 1
}
[[ "$T06_output" == 'T06 actual runtime reader rejected dual configuration' ]]
if grep -Fq -- "$T06_direct_value" <<< "$T06_output" || grep -Fq -- "$T06_file_path" <<< "$T06_output"; then
    printf 'T06 exposed a synthetic secret setting in output\n' >&2
    exit 1
fi
printf 'PASS T06 actual runtime secret reader rejects direct and _FILE values without disclosure.\n'

original_bootstrap="$test_root/original-web-bootstrap-fixture.sh"
cat > "$original_bootstrap" <<'SH'
# Web branch from verified base commit 0b54bb93034f51e8315d4baa75f084efb04852a4
# Keep the historical invocation literal so shallow clones need no Git history
native_run_migrations() {
    local kind="$1" private_url
    private_url="$(native_database_url)"
    [[ "$kind" == web ]] || die 'the original Web fixture supports only Web migrations'
    if ! (cd "$REPO_ROOT" && NUXT_WEB_DB_URL="$private_url" COREPACK_ENABLE_NETWORK=0 \
        timeout 120s pnpm --filter web run db:migrate) > /dev/null 2>&1; then
        unset private_url
        die 'native canonical Web migration failed; credential-bearing output is not collected'
    fi
    unset private_url
}
SH
chmod 600 "$original_bootstrap"
negative_control_dir="$test_root/negative-control"
mkdir -m 700 -- "$negative_control_dir"
if env -i \
    "PATH=$test_bin:$PATH" \
    "HOME=${HOME:-/tmp}" \
    "BOOTSTRAP=$repo_root/scripts/database-schema-bootstrap" \
    "ORIGINAL_WEB_FIXTURE=$original_bootstrap" \
    "SECRET_READER_MODULE=$repo_root/apps/web/server/utils/runtime-secret.mjs" \
    "TEST_CAPTURE_DIR=$negative_control_dir" \
    PGHOST=127.0.0.1 \
    PGPORT=55432 \
    PGUSER=aa_rbac_test \
    PGPASSWORD=synthetic-test-value \
    PGDATABASE=aa_rbac_web_test \
    PGOPTIONS= \
    bash --noprofile --norc -c '
        set -euo pipefail
        source "$BOOTSTRAP"
        source "$ORIGINAL_WEB_FIXTURE"
        native_run_migrations web
    ' > "$negative_control_dir/stdout" 2> "$negative_control_dir/stderr"; then
    printf 'Expected the original Web migration invocation to fail without selectors\n' >&2
    exit 1
fi
grep -Fxq 'APP_ENV=<unset>' "$negative_control_dir/pnpm.env"
grep -Fxq 'NUXT_APP_ENV=<unset>' "$negative_control_dir/pnpm.env"
grep -Fxq 'NODE_ENV=<unset>' "$negative_control_dir/pnpm.env"
grep -Fxq 'arg=--filter' "$negative_control_dir/pnpm.env"
grep -Fxq 'NUXT_WEB_DB_URL_PRESENT=true' "$negative_control_dir/pnpm.env"
grep -Fxq 'COREPACK_ENABLE_NETWORK=0' "$negative_control_dir/pnpm.env"
grep -Fxq 'arg=web' "$negative_control_dir/pnpm.env"
grep -Fxq 'argc=6' "$negative_control_dir/timeout.args"
grep -Fxq 'arg=120s' "$negative_control_dir/timeout.args"
grep -Fxq 'arg=pnpm' "$negative_control_dir/timeout.args"
grep -Fxq 'arg=--filter' "$negative_control_dir/timeout.args"
grep -Fxq 'arg=web' "$negative_control_dir/timeout.args"
grep -Fxq 'arg=run' "$negative_control_dir/timeout.args"
grep -Fxq 'arg=db:migrate' "$negative_control_dir/timeout.args"
grep -Fxq 'RuntimeSecretError:Invalid runtime secret configuration for NUXT_WEB_DB_URL' \
    "$negative_control_dir/runtime-secret.outcome"
[[ ! -s "$negative_control_dir/runtime-secret.stdout" && ! -s "$negative_control_dir/runtime-secret.stderr" ]]
[[ "$(cat "$negative_control_dir/stderr")" == 'ERROR: native canonical Web migration failed; credential-bearing output is not collected' ]]
[[ ! -s "$negative_control_dir/stdout" ]]
assert_no_sensitive_output "$negative_control_dir"
printf 'PASS T01 negative control fails with the original Web invocation and actual secret reader.\n'

T07_dir="$test_root/T07"
mkdir -m 700 -- "$T07_dir"
if ! env -i \
    "PATH=$test_bin:$PATH" \
    "HOME=${HOME:-/tmp}" \
    "BOOTSTRAP=$repo_root/scripts/database-schema-bootstrap" \
    "TEST_CAPTURE_DIR=$T07_dir" \
    APP_ENV=production \
    PGHOST=127.0.0.1 \
    PGPORT=55432 \
    PGUSER=aa_rbac_test \
    PGPASSWORD=synthetic-test-value \
    PGDATABASE=aa_rbac_api_test \
    PGOPTIONS= \
    bash --noprofile --norc -c '
        set -euo pipefail
        source "$BOOTSTRAP"
        native_preflight() {
            [[ "$#" -eq 2 && "$2" == api ]] || exit 110
            native_run_migrations "$2"
            exit 0
        }
        main generate --native
    ' > "$T07_dir/stdout" 2> "$T07_dir/stderr"; then
    printf 'Expected T07 API-only native bootstrap to succeed with its existing selector assignment\n' >&2
    exit 1
fi
grep -Fxq 'APP_ENV=development' "$T07_dir/cargo.env"
grep -Fxq 'DATABASE_URL_PRESENT=true' "$T07_dir/cargo.env"
grep -Fxq 'NUXT_WEB_DB_URL_PRESENT=false' "$T07_dir/cargo.env"
grep -Fxq 'arg=300s' "$T07_dir/timeout.args"
[[ ! -e "$T07_dir/pnpm.env" ]]
assert_no_sensitive_output "$T07_dir"
printf 'PASS T07 native generate defaults to API-only and preserves the API migration invocation.\n'
