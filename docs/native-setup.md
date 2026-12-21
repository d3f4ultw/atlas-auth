# Native setup on a new machine

This guide uses native processes and new, empty development databases. Keep
existing/shared databases separate. No private engineering documents, reports,
agent configuration, generated files, or container runtime are needed.

## Prerequisites

- Linux with Bash, Python 3, Git, a C compiler, OpenSSL development headers,
  `pkg-config`, and the usual native Rust build tools
- Node.js 24.15 or newer within major 24; Node.js 24.22.1 is validated here
- Exactly pnpm 12.25.1, as declared by `package.json`
- Rust 1.88 or newer with Cargo; Rust 1.100.0 is validated here
- PostgreSQL 19 server and clients, including the `pgcrypto` extension

Use the PostgreSQL distribution's native package instructions for your OS. A
server alone is insufficient when local administration or dumps require matching
clients. The application keeps Auth and Web in separate databases. S04 uses
PostgreSQL-only operation and requires `REDIS_ENABLED=false`; Redis settings are
outside the S04 setup path. Vite+ is not declared by this workspace; use the
existing Nuxt scripts.

The JavaScript workspace requires Node.js `^22.22.3 || ^24.15.0 || >=26.0.0`.
Use a release in that range; Node.js 20 is insufficient for this lockfile.
The Rust minimum reflects locked dependency metadata; the minimum toolchain
itself has not been exercised by the validation on Rust 1.100.0.

From the repository root:

```bash
pnpm --version
node --version
rustc --version
psql --version
export SHARP_IGNORE_GLOBAL_LIBVIPS=1
pnpm install --frozen-lockfile
cargo build --locked --manifest-path apps/api/Cargo.toml --bin api --bin api-db-migrate
```

Cargo downloads locked dependencies and embeds the canonical API migrations.
Never replay the migrations on top of the final API schema snapshot.

The Sharp setting selects its locked platform binaries instead of an undeclared
system libvips. Without it, a globally installed libvips can trigger Sharp's
upstream source-build fallback, which invokes a different package manager and
needs extra build dependencies. Keep dependency lifecycle scripts enabled.

## Create the database identities

Use a dedicated PostgreSQL 19 development cluster. The following example names
must be absent before setup; a name collision is a reason to inspect the target,
not to drop an existing role or database. Canonical API migrations refer to the
four `atlas_auth_*` identities explicitly, so preserve those role names.

Connect as the administrator of that new cluster, substituting its port and
administrator name. Password prompts are interactive; do not place passwords
in shell arguments, recorded terminal output, or shared SQL files.

```bash
psql --no-psqlrc --set ON_ERROR_STOP=1 --host 127.0.0.1 \
  --port '<pg-port>' --username '<cluster-admin>' --dbname postgres
```

Run these statements in that session. They create no application account or
Owner assignment. The provisioner remains offline with no password configured.

```sql
SELECT current_setting('server_version_num'), current_database(), session_user;
CREATE ROLE atlas_auth_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE atlas_auth_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE atlas_auth_dev LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE atlas_auth_provisioner LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT atlas_auth_owner TO atlas_auth_migrator WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
CREATE DATABASE atlas_auth_local OWNER atlas_auth_owner;
REVOKE ALL ON DATABASE atlas_auth_local FROM PUBLIC;
GRANT CONNECT ON DATABASE atlas_auth_local TO atlas_auth_migrator, atlas_auth_dev, atlas_auth_provisioner;
\password atlas_auth_migrator
\password atlas_auth_dev
\connect atlas_auth_local
ALTER SCHEMA public OWNER TO atlas_auth_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO atlas_auth_dev, atlas_auth_provisioner;
ALTER DEFAULT PRIVILEGES FOR ROLE atlas_auth_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
\connect postgres
CREATE ROLE atlas_web_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE atlas_web_migrator LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE atlas_web_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT atlas_web_owner TO atlas_web_migrator WITH ADMIN FALSE, INHERIT FALSE, SET TRUE;
CREATE DATABASE atlas_web_local OWNER atlas_web_owner;
REVOKE ALL ON DATABASE atlas_web_local FROM PUBLIC;
GRANT CONNECT ON DATABASE atlas_web_local TO atlas_web_migrator, atlas_web_runtime;
\password atlas_web_migrator
\password atlas_web_runtime
\connect atlas_web_local
ALTER SCHEMA public OWNER TO atlas_web_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO atlas_web_runtime;
\quit
```

The NOLOGIN owners own schemas and objects. Migrators may explicitly select
their owner role on their own connection. Runtime identities receive no owner
membership, database ownership, schema CREATE, or migration history privileges.

## Prepare private development configuration

The following command creates mode-0600 service files from public templates and
generates fresh application secrets without printing them. It refuses to
overwrite existing files. Run it once from the repository root.

```bash
python3 - <<'PY'
import os, re, secrets
from pathlib import Path

os.umask(0o077)
specs = [
    ('env-example/.env.api.development.example', 'apps/api/.env', {
        'JWT_ACCESS_SECRET': secrets.token_hex(64),
        'TOTP_ENCRYPTION_KEY': secrets.token_hex(32),
        'EMAIL_OUTBOX_ENCRYPTION_KEY': secrets.token_hex(32),
        'EMAIL_PROVIDER': 'disabled',
    }),
    ('env-example/.env.web.development.example', 'apps/web/.env', {
        'NUXT_SECRET': secrets.token_hex(64),
    }),
]
for source, destination, replacements in specs:
    text = Path(source).read_text()
    for key, value in replacements.items():
        line = f'{key}="{value}"'
        pattern = rf'(?m)^{key}=.*$'
        text = re.sub(pattern, lambda match: line, text) if re.search(pattern, text) else text + '\n' + line + '\n'
    with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as output:
        output.write(text)
PY
```

Edit the two private files locally. In `apps/api/.env`, set `DATABASE_URL` to
the `atlas_auth_dev` connection for `atlas_auth_local`. In `apps/web/.env`, set
`NUXT_WEB_DB_URL` to the `atlas_web_runtime` connection for `atlas_web_local`.
Use `127.0.0.1` and the chosen PostgreSQL port. URI-encode reserved characters in
passwords. Keep the API at `127.0.0.1:3000`, Web at `localhost:3001`, and the
template CORS/origin/BFF URLs aligned unless intentionally choosing other ports.

Create two additional private mode-0600 files using a local editor:

- `apps/api/.env.migrator.local`: a shell assignment named `DATABASE_URL` with
  the `atlas_auth_migrator` connection, selecting `atlas_auth_owner`
- `apps/web/.env.migrator.local`: a shell assignment named `NUXT_WEB_DB_URL`
  with the `atlas_web_migrator` connection, selecting `atlas_web_owner`

For each migrator URL append `?options=-c%20role%3D<owner-role>`, substituting
the corresponding owner name. If the URL already has query parameters, append
`&options=...` instead. Use one quoted assignment per file. These are locally
authored shell files; source only files you trust. Keep migration credentials
out of the service `.env` files. The API migration executable does not load
dotenv automatically; the subshells below export its configuration explicitly.

```bash
(
  set +x
  set -a
  . apps/api/.env.migrator.local
  set +a
  APP_ENV=development cargo run --locked --manifest-path apps/api/Cargo.toml --bin api-db-migrate
)
(
  set +x
  set -a
  . apps/web/.env.migrator.local
  set +a
  APP_ENV=development pnpm --filter web run db:migrate
)
```

Compare the API migration history with the forward migration files from this
checkout. With the API migration connection selected through your local
PostgreSQL connection settings, run this from the repository root in Bash.

```bash
(
  set -e -o pipefail
  expected_versions=$(printf '%s\n' apps/api/migrations/*.up.sql |
    sed -E 's|.*/([0-9]+)_.*|\1|' | LC_ALL=C sort)
  actual_versions=$(psql -XAt -v ON_ERROR_STOP=1 -c \
    'SELECT version FROM _sqlx_migrations WHERE success IS TRUE ORDER BY version')
  failed_count=$(psql -XAt -v ON_ERROR_STOP=1 -c \
    'SELECT count(*) FROM _sqlx_migrations WHERE success IS NOT TRUE')
  diff -u <(printf '%s\n' "$expected_versions") <(printf '%s\n' "$actual_versions")
  test "$failed_count" = 0
  printf 'Latest API migration %s\n' "${expected_versions##*$'\n'}"
)
```

The release baseline has 33 successful API versions through `20261217000003`.
Verify six Web versions, `000` through `005`, in `web_schema_migrations` using the
Web migration connection. Application tables start empty, including
`owner_assignment`.

## Grant the runtime permissions

Reconnect as the new cluster administrator with the earlier `psql` command and
run these grants after the migrations. They preserve the migration-defined
restricted administrative proof/function privileges. The S04 migration grants
`administrative_email_intents` SELECT/INSERT and only the required UPDATE
columns; keep it outside the ordinary table grant list below. Administrative
mail operations require the configured SMTP sender; the log provider does not
submit administrative mail. C14 administrative recovery also requires
`PASSWORD_RESET_TOKEN_TTL_MINUTES` to be at least 3; the public reset flow keeps
its configured TTL, and C15 email verification does not use this setting. The
worker cancels any token with 150 seconds or less remaining before SMTP.

```sql
\connect atlas_auth_local
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.users, public.sessions, public.refresh_tokens, public.security_events,
  public.password_reset_tokens, public.oauth_accounts, public.oauth_states,
  public.recovery_codes, public.auth_challenges, public.two_factor_pending,
  public.email_change_tokens, public.email_verification_tokens,
  public.password_reset_cycles, public.password_reset_delivery_reservations,
  public.sensitive_reauth_challenges, public.sensitive_oidc_reauth_transactions,
  public.email_outbox, public.registration_work TO atlas_auth_dev;
GRANT SELECT ON TABLE public.owner_assignment TO atlas_auth_dev;
GRANT SELECT, INSERT ON TABLE public.administrative_audit_events TO atlas_auth_dev;
\connect atlas_web_local
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  public.app_user_profiles, public.user_preferences TO atlas_web_runtime;
\quit
```

No broad `ALL TABLES`, default runtime DDL rights, superuser runtime, or public
privileged-function grants are required. Keep the provisioner credential
unconfigured; ordinary installation does not provision a privileged account.

## Preflight the private provisioner

Keep the provisioner offline during ordinary development setup. Before any
authorized provisioning use, after the API migration history check and runtime
grants are complete, run the read-only checks below as the authorized API
migrator selecting `atlas_auth_owner`. Repeat them after role or ACL
maintenance. Keep trusted role and privilege administration quiescent while
provisioning is enabled. The checks do not fence later changes by a trusted
administrator.

Connect with the same loopback host and port used for the new cluster, then run
`SET ROLE atlas_auth_owner` in that `psql` session:

```bash
psql --no-psqlrc --set ON_ERROR_STOP=1 --host 127.0.0.1 \
  --port '<pg-port>' --username atlas_auth_migrator --dbname atlas_auth_local
```

The first result, `migration_safe`, mirrors the database migration's
provisioner catalog predicate. Missing any required API role, protected
function, public schema, or public relation (`users`, `sessions`,
`oauth_accounts`, `owner_assignment`, or `administrative_audit_events`) produces
`false`. `preparation_defaults_safe` is separate:
it checks the accepted owner default-function-EXECUTE preparation rule and is
not part of the migration's current-object privilege predicate. It requires a
global function-default ACL row for `atlas_auth_owner` that removes the
built-in `PUBLIC EXECUTE` default, and it rejects any function-default
`EXECUTE` grant to a non-owner role, including `PUBLIC`, in either that global
row or the `public`-schema-specific row. A missing global row is unsafe because
PostgreSQL falls back to its built-in `PUBLIC EXECUTE` default; a
schema-specific revoke cannot remove that built-in global grant.
Both results must be `true` before authorized provisioning. This is a read-only
preflight; it does not grant, revoke, or repair privileges.

```sql
SET ROLE atlas_auth_owner;

-- BEGIN_PROVISIONER_CATALOG_PREFLIGHT
WITH RECURSIVE inputs AS (
    SELECT
        (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'atlas_auth_provisioner') AS provisioner_oid,
        (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'atlas_auth_owner') AS canonical_owner_oid,
        (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'atlas_auth_migrator') AS migrator_oid,
        (SELECT relation.oid FROM pg_catalog.pg_class AS relation
         WHERE relation.oid = pg_catalog.to_regclass('public.sessions')
           AND relation.relkind IN ('r', 'p')) AS sessions_oid,
        (SELECT relowner FROM pg_catalog.pg_class
         WHERE oid = pg_catalog.to_regclass('public.sessions')
           AND relkind IN ('r', 'p')) AS sessions_owner_oid,
        (SELECT datdba FROM pg_catalog.pg_database
         WHERE datname = pg_catalog.current_database()) AS database_owner_oid,
        (SELECT oid FROM pg_catalog.pg_database
         WHERE datname = pg_catalog.current_database()) AS database_oid,
        (SELECT oid FROM pg_catalog.pg_namespace
         WHERE nspname = 'public') AS public_schema_oid,
        (SELECT nspowner FROM pg_catalog.pg_namespace
         WHERE nspname = 'public') AS public_schema_owner_oid,
        (SELECT relation.oid FROM pg_catalog.pg_class AS relation
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid = relation.relnamespace
         WHERE namespace.nspname = 'public'
           AND relation.relname = 'users'
           AND relation.relkind IN ('r', 'p')) AS users_oid,
        (SELECT relation.oid FROM pg_catalog.pg_class AS relation
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid = relation.relnamespace
         WHERE namespace.nspname = 'public'
           AND relation.relname = 'oauth_accounts'
           AND relation.relkind IN ('r', 'p')) AS oauth_accounts_oid,
        (SELECT relation.oid FROM pg_catalog.pg_class AS relation
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid = relation.relnamespace
         WHERE namespace.nspname = 'public'
           AND relation.relname = 'owner_assignment'
           AND relation.relkind IN ('r', 'p')) AS owner_assignment_oid,
        (SELECT relation.oid FROM pg_catalog.pg_class AS relation
         JOIN pg_catalog.pg_namespace AS namespace
           ON namespace.oid = relation.relnamespace
         WHERE namespace.nspname = 'public'
           AND relation.relname = 'administrative_audit_events'
           AND relation.relkind IN ('r', 'p')) AS administrative_audit_events_oid,
        pg_catalog.to_regprocedure('public.provision_owner(uuid,uuid)')::oid AS provision_owner_oid,
        (SELECT proowner FROM pg_catalog.pg_proc
         WHERE oid = pg_catalog.to_regprocedure('public.provision_owner(uuid,uuid)'))
            AS provision_owner_owner_oid,
        pg_catalog.to_regprocedure('public.owner_password_hash_is_usable(text)')::oid AS password_check_oid,
        pg_catalog.to_regprocedure('public.owner_provisioning_status(uuid)')::oid AS status_oid,
        pg_catalog.to_regprocedure('public.invalidate_administrative_security_epoch()')::oid AS epoch_function_oid
),
required_functions AS (
    SELECT routine.*
    FROM pg_catalog.pg_proc AS routine
    CROSS JOIN inputs
    WHERE routine.oid IN (
        inputs.provision_owner_oid,
        inputs.password_check_oid,
        inputs.status_oid,
        inputs.epoch_function_oid
    )
),
candidate_roles(oid) AS (
    SELECT inputs.provisioner_oid
    FROM inputs
    WHERE inputs.provisioner_oid IS NOT NULL
    UNION
    SELECT role.oid
    FROM pg_catalog.pg_roles AS role
    CROSS JOIN inputs
    WHERE inputs.provisioner_oid IS NOT NULL
      AND (
          pg_catalog.pg_has_role(inputs.provisioner_oid, role.oid, 'MEMBER')
          OR pg_catalog.pg_has_role(inputs.provisioner_oid, role.oid, 'USAGE')
          OR pg_catalog.pg_has_role(inputs.provisioner_oid, role.oid, 'SET')
      )
),
directly_unsafe_roles(oid) AS (
    SELECT role.oid
    FROM pg_catalog.pg_roles AS role
    CROSS JOIN inputs
    WHERE role.rolsuper
       OR role.rolcreaterole
       OR role.rolcreatedb
       OR role.rolreplication
       OR role.rolbypassrls
       OR role.oid IN (
           inputs.canonical_owner_oid,
           inputs.migrator_oid,
           inputs.provision_owner_owner_oid,
           inputs.sessions_owner_oid,
           inputs.database_owner_oid,
           inputs.public_schema_owner_oid
       )
       OR pg_catalog.has_table_privilege(
           role.oid,
           inputs.sessions_oid,
           'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'
       )
       OR pg_catalog.has_any_column_privilege(
           role.oid,
           inputs.sessions_oid,
           'SELECT,INSERT,UPDATE,REFERENCES'
       )
       OR role.oid = inputs.sessions_owner_oid
       OR pg_catalog.pg_has_role(role.oid, inputs.sessions_owner_oid, 'USAGE')
       OR role.oid = inputs.database_owner_oid
       OR pg_catalog.pg_has_role(role.oid, inputs.database_owner_oid, 'USAGE')
       OR pg_catalog.has_database_privilege(
           role.oid,
           inputs.database_oid,
           'CREATE'
       )
       OR role.oid = inputs.public_schema_owner_oid
       OR pg_catalog.pg_has_role(role.oid, inputs.public_schema_owner_oid, 'USAGE')
       OR pg_catalog.has_schema_privilege(role.oid, inputs.public_schema_oid, 'CREATE')
       OR (
           inputs.canonical_owner_oid IS NOT NULL
           AND (
               pg_catalog.pg_has_role(role.oid, inputs.canonical_owner_oid, 'MEMBER')
               OR pg_catalog.pg_has_role(role.oid, inputs.canonical_owner_oid, 'USAGE')
               OR pg_catalog.pg_has_role(role.oid, inputs.canonical_owner_oid, 'SET')
           )
       )
       OR (
           inputs.migrator_oid IS NOT NULL
           AND (
               pg_catalog.pg_has_role(role.oid, inputs.migrator_oid, 'MEMBER')
               OR pg_catalog.pg_has_role(role.oid, inputs.migrator_oid, 'USAGE')
               OR pg_catalog.pg_has_role(role.oid, inputs.migrator_oid, 'SET')
           )
       )
       OR (
           inputs.provision_owner_owner_oid IS NOT NULL
           AND (
               pg_catalog.pg_has_role(role.oid, inputs.provision_owner_owner_oid, 'MEMBER')
               OR pg_catalog.pg_has_role(role.oid, inputs.provision_owner_owner_oid, 'USAGE')
               OR pg_catalog.pg_has_role(role.oid, inputs.provision_owner_owner_oid, 'SET')
           )
       )
),
unsafe_roles(oid) AS (
    SELECT oid FROM directly_unsafe_roles
    UNION
    SELECT role.oid
    FROM pg_catalog.pg_roles AS role
    JOIN unsafe_roles AS unsafe
      ON pg_catalog.pg_has_role(role.oid, unsafe.oid, 'MEMBER')
      OR pg_catalog.pg_has_role(role.oid, unsafe.oid, 'USAGE')
      OR pg_catalog.pg_has_role(role.oid, unsafe.oid, 'SET')
),
catalog_violations AS (
    SELECT 1
    FROM inputs
    WHERE inputs.provisioner_oid IS NULL
       OR inputs.canonical_owner_oid IS NULL
       OR inputs.migrator_oid IS NULL
       OR inputs.sessions_oid IS NULL
       OR inputs.sessions_owner_oid IS NULL
       OR inputs.database_owner_oid IS NULL
       OR inputs.database_oid IS NULL
       OR inputs.public_schema_oid IS NULL
       OR inputs.public_schema_owner_oid IS NULL
       OR inputs.users_oid IS NULL
       OR inputs.oauth_accounts_oid IS NULL
       OR inputs.owner_assignment_oid IS NULL
       OR inputs.administrative_audit_events_oid IS NULL
       OR inputs.provision_owner_oid IS NULL
       OR inputs.provision_owner_owner_oid IS NULL
       OR inputs.password_check_oid IS NULL
       OR inputs.status_oid IS NULL
       OR inputs.epoch_function_oid IS NULL
    UNION ALL
    SELECT 1
    FROM candidate_roles AS candidate
    JOIN unsafe_roles AS unsafe ON unsafe.oid = candidate.oid
    UNION ALL
    SELECT 1
    FROM candidate_roles AS candidate
    JOIN pg_catalog.pg_auth_members AS membership
      ON membership.member = candidate.oid
    JOIN unsafe_roles AS unsafe ON unsafe.oid = membership.roleid
    WHERE membership.admin_option
    UNION ALL
    SELECT 1
    FROM pg_catalog.pg_roles AS other_role
    CROSS JOIN inputs
    WHERE inputs.provisioner_oid IS NOT NULL
      AND other_role.oid <> inputs.provisioner_oid
      AND NOT other_role.rolsuper
      AND (
          pg_catalog.pg_has_role(other_role.oid, inputs.provisioner_oid, 'MEMBER')
          OR pg_catalog.pg_has_role(other_role.oid, inputs.provisioner_oid, 'USAGE')
          OR pg_catalog.pg_has_role(other_role.oid, inputs.provisioner_oid, 'SET')
      )
    UNION ALL
    SELECT 1
    FROM inputs
    WHERE inputs.provisioner_oid = inputs.canonical_owner_oid
       OR inputs.provisioner_oid = inputs.provision_owner_owner_oid
       OR inputs.provisioner_oid = inputs.migrator_oid
       OR pg_catalog.pg_has_role(
           inputs.provisioner_oid, inputs.provision_owner_owner_oid, 'MEMBER'
       )
       OR pg_catalog.pg_has_role(
           inputs.provisioner_oid, inputs.provision_owner_owner_oid, 'USAGE'
       )
       OR pg_catalog.pg_has_role(
           inputs.provisioner_oid, inputs.provision_owner_owner_oid, 'SET'
       )
       OR pg_catalog.pg_has_role(
           inputs.provisioner_oid, inputs.canonical_owner_oid, 'MEMBER'
       )
       OR pg_catalog.pg_has_role(
           inputs.provisioner_oid, inputs.canonical_owner_oid, 'USAGE'
       )
       OR pg_catalog.pg_has_role(
           inputs.provisioner_oid, inputs.canonical_owner_oid, 'SET'
       )
       OR pg_catalog.pg_has_role(inputs.provisioner_oid, inputs.migrator_oid, 'MEMBER')
       OR pg_catalog.pg_has_role(inputs.provisioner_oid, inputs.migrator_oid, 'USAGE')
       OR pg_catalog.pg_has_role(inputs.provisioner_oid, inputs.migrator_oid, 'SET')
),
function_violations AS (
    SELECT 1
    FROM required_functions AS routine
    CROSS JOIN inputs
    WHERE routine.proowner <> inputs.provision_owner_owner_oid
       OR routine.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, pg_temp']
       OR (routine.oid = inputs.password_check_oid AND routine.prosecdef)
       OR (
           routine.oid IN (
               inputs.provision_owner_oid,
               inputs.status_oid,
               inputs.epoch_function_oid
           )
           AND NOT routine.prosecdef
       )
       OR EXISTS (
           SELECT 1
           FROM pg_catalog.aclexplode(
               COALESCE(routine.proacl, pg_catalog.acldefault('f', routine.proowner))
           ) AS privilege
           WHERE privilege.privilege_type = 'EXECUTE'
             AND privilege.grantee <> routine.proowner
             AND (
                 routine.oid IN (
                     inputs.password_check_oid,
                     inputs.epoch_function_oid
                 )
                 OR privilege.grantee <> inputs.provisioner_oid
                 OR privilege.is_grantable
             )
       )
    UNION ALL
    SELECT 1
    FROM inputs
    WHERE (
        SELECT count(*) FROM required_functions
    ) <> 4
       OR NOT EXISTS (
           SELECT 1
           FROM pg_catalog.pg_trigger AS trigger
           WHERE trigger.tgrelid = inputs.users_oid
             AND trigger.tgname = 'users_invalidate_administrative_security_epoch'
             AND trigger.tgfoid = inputs.epoch_function_oid
             AND trigger.tgenabled = 'O'
             AND NOT trigger.tgisinternal
       )
)
SELECT
    NOT EXISTS (SELECT 1 FROM catalog_violations)
        AND NOT EXISTS (SELECT 1 FROM function_violations)
        AS migration_safe,
    inputs.canonical_owner_oid IS NOT NULL
        AND inputs.public_schema_oid IS NOT NULL
        AND EXISTS (
            SELECT 1
            FROM pg_catalog.pg_default_acl AS defaults
            WHERE defaults.defaclrole = inputs.canonical_owner_oid
              AND defaults.defaclnamespace = 0
              AND defaults.defaclobjtype = 'f'
              AND defaults.defaclacl IS NOT NULL
        )
        AND NOT EXISTS (
            SELECT 1
            FROM pg_catalog.pg_default_acl AS defaults
            WHERE defaults.defaclrole = inputs.canonical_owner_oid
              AND defaults.defaclobjtype = 'f'
              AND defaults.defaclnamespace IN (0, inputs.public_schema_oid)
              AND (
                  defaults.defaclacl IS NULL
                  OR EXISTS (
                      SELECT 1
                      FROM pg_catalog.aclexplode(defaults.defaclacl) AS privilege
                      WHERE privilege.grantee <> defaults.defaclrole
                        AND privilege.privilege_type = 'EXECUTE'
                  )
              )
        ) AS preparation_defaults_safe
FROM inputs;
-- END_PROVISIONER_CATALOG_PREFLIGHT
```

Do not treat `pg_default_acl` as an existing `sessions` grant. Its separate
result concerns functions created in the future by the Owner role.

## Focused S04 worker tests

The S04 worker selectors are ignored integration tests inside the API library.
Give each selector its own fresh disposable PostgreSQL 19 database. Each
database must use the case prefix in the table, the restricted setup/runtime
roles from the native S04 test preparation, the same loopback PostgreSQL
endpoint for both URLs, and the migrated S04 schema. The setup URL must select
the setup login role; the runtime URL must select the restricted runtime login
role. `auth_closure::pools_for_case` verifies the database name, role identities,
loopback host, endpoint, runtime privileges, and PostgreSQL version. The fixture
also rejects a database that already contains administrative email intents.

| Environment-key prefix | Required database prefix | Ignored test selector |
| --- | --- | --- |
| `S04_WORKER_SMTP` | `aa_rbac_closure_s04_worker_smtp_` | `s04_worker_real_smtp_claims_uncertainty_and_finalization_recovery` |
| `S04_WORKER_SHUTDOWN` | `aa_rbac_closure_s04_worker_shutdown_` | `s04_worker_loop_shutdown_drains_and_restart_never_reclaims_uncertain_send` |
| `S04_RECOVERY_FINALIZATION` | `aa_rbac_closure_s04_recovery_finalization_` | `s04_worker_recovery_finalization_preserves_newer_token_from_older_started_transaction` |
| `S04_WORKER_INELIGIBLE` | `aa_rbac_closure_s04_worker_ineligible_` | `s04_worker_ineligible_token_retention_observes_user_token_intent_lock_order` |
| `S04_WORKER_DATABASE_ACK` | `aa_rbac_closure_s04_worker_database_ack_` | `s04_worker_database_acknowledgement_uncertainty_never_repeats_smtp` |
| `S04_WORKER_QUEUE_PROGRESS` | `aa_rbac_closure_s04_worker_queue_progress_` | `s04_worker_queue_progress_survives_finalization_failures` |
| `S04_WORKER_DECRYPTION_RECOVERY` | `aa_rbac_closure_s04_worker_decryption_recovery_` | `s04_worker_cancellation_and_decryption_recovery_preserve_eligible_intents` |
| `S04_WORKER_NEAR_EXPIRY` | `aa_rbac_closure_s04_worker_near_expiry_` | `s04_worker_cancels_insufficient_remaining_lifetime_before_smtp` |

For every row, export `<prefix>_DATABASE_NAME`,
`<prefix>_SETUP_DATABASE_URL`, and `<prefix>_RUNTIME_DATABASE_URL`; for example,
the first row uses `S04_WORKER_SMTP_DATABASE_NAME`,
`S04_WORKER_SMTP_SETUP_DATABASE_URL`, and
`S04_WORKER_SMTP_RUNTIME_DATABASE_URL`. Choose a fresh unique suffix for each
database name. Verify that none of the eight exact names already exists before
creating the disposable test databases; never reuse a database from another
test or task.

Keep the URLs and passwords in a private, mode-0600 environment file outside
the repository. Keep the cleanup password in a separate mode-0600 `PGPASSFILE`,
also outside the repository. Set `S04_WORKER_TEST_ENV_FILE` to the absolute
environment-file path before opening a new subshell. Also set
`AUTH_CLOSURE_ISOLATED=1`, `RBAC_TEST_ISOLATED=1`, and the three existing
`AUTH_CLOSURE_*_ROLE` values. Set `S04_WORKER_DATABASE_ADMIN_ROLE` to the
same value as `AUTH_CLOSURE_SETUP_ROLE`. For this canonical setup, set both to
`atlas_auth_migrator` and set `AUTH_CLOSURE_OWNER_ROLE` to `atlas_auth_owner`.
The owner role is `NOLOGIN`; each cleanup command uses a command-scoped
`PGOPTIONS=-c role=atlas_auth_owner` to drop only databases owned by that role.
Do not grant `CREATEDB` or superuser privileges for cleanup. Keep `PGOPTIONS`
unset for Cargo; the command-scoped role switch applies only to `dropdb`.

Set `S04_WORKER_PGHOST` to the literal loopback address `127.0.0.1` or `::1`
and `S04_WORKER_PGPORT` to the selected PostgreSQL port. Use that same endpoint
in both database URLs. Bracket IPv6 in the URLs as `[::1]`; pass `::1` without
brackets to the cleanup command. The setup and runtime URLs must select their
corresponding role and the case database name. The Rust fixture verifies the
URL identity before connecting and confirms the server-reported database,
role, and endpoint after acquisition.

Run the following from the repository root. Its static preflight checks the
private-file permissions, PostgreSQL-only setting, isolated database names,
URL roles, database paths, and literal loopback endpoint before Cargo starts.
It does not connect to PostgreSQL. The subshell keeps sourced credentials and
traps out of the caller's shell, and shell tracing stays disabled while the
private environment is sourced.

Create and review the environment file yourself; do not source a file supplied
by an untrusted party.

```bash
(
  set +x
  set -euo pipefail

  : "${S04_WORKER_TEST_ENV_FILE:?Set the private S04 worker environment-file path}"
  [[ "$S04_WORKER_TEST_ENV_FILE" == /* && -f "$S04_WORKER_TEST_ENV_FILE" && ! -L "$S04_WORKER_TEST_ENV_FILE" ]] || {
    printf '%s\n' 'Refusing a missing, relative, or linked S04 environment file' >&2
    exit 1
  }
  repo_root=$(realpath -e -- "$(git rev-parse --show-toplevel)")
  [[ "$(realpath -e -- "$PWD")" == "$repo_root" ]] || {
    printf '%s\n' 'Run the S04 worker procedure from the repository root' >&2
    exit 1
  }
  env_file=$(realpath -e -- "$S04_WORKER_TEST_ENV_FILE")
  case "$env_file" in "$repo_root"/*) printf '%s\n' 'Keep the S04 environment file outside the repository' >&2; exit 1 ;; esac
  [[ "$(stat -c '%a' -- "$env_file")" == 600 ]] || {
    printf '%s\n' 'The S04 environment file must have mode 0600' >&2
    exit 1
  }

  set -a
  . "$env_file"
  set +a
  unset PGHOST PGHOSTADDR PGPORT PGUSER PGPASSWORD PGDATABASE PGOPTIONS PGSERVICE PGSERVICEFILE PGPASSFILE PGSSLMODE PGSSLROOTCERT PGSSLCERT PGSSLKEY

  python3 - <<'PY'
import ipaddress
import os
import re
import stat
from pathlib import Path
from urllib.parse import unquote, urlsplit

required = [
    "REDIS_ENABLED", "S04_WORKER_PGHOST", "S04_WORKER_PGPORT",
    "S04_WORKER_CLEANUP_PGPASSFILE", "S04_WORKER_DATABASE_ADMIN_ROLE",
    "AUTH_CLOSURE_SETUP_ROLE", "AUTH_CLOSURE_OWNER_ROLE",
    "AUTH_CLOSURE_RUNTIME_ROLE", "AUTH_CLOSURE_ISOLATED", "RBAC_TEST_ISOLATED",
]
for key in required:
    if not os.environ.get(key):
        raise SystemExit(f"Missing required S04 setting: {key}")
if os.environ["REDIS_ENABLED"] != "false":
    raise SystemExit("S04 requires REDIS_ENABLED=false")
if os.environ["AUTH_CLOSURE_ISOLATED"] != "1" or os.environ["RBAC_TEST_ISOLATED"] != "1":
    raise SystemExit("S04 isolated-test consent is required")
if os.environ["AUTH_CLOSURE_OWNER_ROLE"] != "atlas_auth_owner":
    raise SystemExit("S04 tests require the canonical atlas_auth_owner role")
if os.environ["AUTH_CLOSURE_SETUP_ROLE"] != "atlas_auth_migrator":
    raise SystemExit("S04 worker cleanup requires the canonical atlas_auth_migrator setup role")
if os.environ["S04_WORKER_DATABASE_ADMIN_ROLE"] != os.environ["AUTH_CLOSURE_SETUP_ROLE"]:
    raise SystemExit("S04 cleanup role must equal AUTH_CLOSURE_SETUP_ROLE")
if len({os.environ[key] for key in ("AUTH_CLOSURE_SETUP_ROLE", "AUTH_CLOSURE_OWNER_ROLE", "AUTH_CLOSURE_RUNTIME_ROLE")}) != 3:
    raise SystemExit("S04 setup, owner, and runtime roles must be distinct")

repo = Path.cwd().resolve()
passfile = Path(os.environ["S04_WORKER_CLEANUP_PGPASSFILE"])
if not passfile.is_absolute() or passfile.is_symlink() or not passfile.is_file():
    raise SystemExit("The cleanup PGPASSFILE must be a regular private file")
passfile = passfile.resolve(strict=True)
if passfile == repo or repo in passfile.parents or stat.S_IMODE(passfile.stat().st_mode) != 0o600:
    raise SystemExit("Keep the cleanup PGPASSFILE outside the repository with mode 0600")

cleanup_host = os.environ["S04_WORKER_PGHOST"]
if cleanup_host not in {"127.0.0.1", "::1"}:
    raise SystemExit("S04 cleanup accepts only the literal loopback hosts 127.0.0.1 and ::1")
host_address = ipaddress.ip_address(cleanup_host)
try:
    port = int(os.environ["S04_WORKER_PGPORT"])
except ValueError as error:
    raise SystemExit("S04_WORKER_PGPORT must be an integer") from error
if not 1 <= port <= 65535:
    raise SystemExit("S04_WORKER_PGPORT is outside the valid TCP port range")

cases = [
    ("S04_WORKER_SMTP", "aa_rbac_closure_s04_worker_smtp_"),
    ("S04_WORKER_SHUTDOWN", "aa_rbac_closure_s04_worker_shutdown_"),
    ("S04_RECOVERY_FINALIZATION", "aa_rbac_closure_s04_recovery_finalization_"),
    ("S04_WORKER_INELIGIBLE", "aa_rbac_closure_s04_worker_ineligible_"),
    ("S04_WORKER_DATABASE_ACK", "aa_rbac_closure_s04_worker_database_ack_"),
    ("S04_WORKER_QUEUE_PROGRESS", "aa_rbac_closure_s04_worker_queue_progress_"),
    ("S04_WORKER_DECRYPTION_RECOVERY", "aa_rbac_closure_s04_worker_decryption_recovery_"),
    ("S04_WORKER_NEAR_EXPIRY", "aa_rbac_closure_s04_worker_near_expiry_"),
]
names = []
for prefix, name_prefix in cases:
    name_key = f"{prefix}_DATABASE_NAME"
    database = os.environ.get(name_key, "")
    if not re.fullmatch(re.escape(name_prefix) + r"[A-Za-z0-9_]+", database):
        raise SystemExit(f"Invalid disposable database identity: {name_key}")
    if len(database) > 63:
        raise SystemExit(f"Disposable database identifier exceeds PostgreSQL's 63-byte limit: {name_key}")
    if database in names:
        raise SystemExit("S04 worker database names must be distinct")
    names.append(database)
    for suffix, role_key in (("SETUP_DATABASE_URL", "AUTH_CLOSURE_SETUP_ROLE"),
                             ("RUNTIME_DATABASE_URL", "AUTH_CLOSURE_RUNTIME_ROLE")):
        url_key = f"{prefix}_{suffix}"
        try:
            parsed = urlsplit(os.environ[url_key])
            url_host = ipaddress.ip_address(parsed.hostname or "")
            url_port = parsed.port
        except (KeyError, ValueError):
            raise SystemExit(f"Invalid isolated PostgreSQL URL: {url_key}")
        if parsed.scheme not in {"postgres", "postgresql"} or url_host != host_address or url_port != port:
            raise SystemExit(f"PostgreSQL URL endpoint does not match the loopback cleanup identity: {url_key}")
        if unquote(parsed.path.lstrip("/")) != database:
            raise SystemExit(f"PostgreSQL URL selects a different disposable database: {url_key}")
        if unquote(parsed.username or "") != os.environ[role_key]:
            raise SystemExit(f"PostgreSQL URL selects a different isolated role: {url_key}")
PY

  cleanup_s04_worker_databases() {
    local test_status=$?
    local cleanup_status=0
    trap - EXIT
    set +e
    while IFS=' ' read -r database prefix; do
      if [[ "$database" == "$prefix"* && "${#database}" -gt "${#prefix}" ]]; then
        PGOPTIONS="-c role=$AUTH_CLOSURE_OWNER_ROLE" \
          PGPASSFILE="$S04_WORKER_CLEANUP_PGPASSFILE" dropdb \
          --if-exists --host "$S04_WORKER_PGHOST" --port "$S04_WORKER_PGPORT" \
          --username "$S04_WORKER_DATABASE_ADMIN_ROLE" "$database" || cleanup_status=1
      else
        printf '%s\n' 'Refusing to drop an unrecognized S04 test database name' >&2
        cleanup_status=1
      fi
    done <<EOF
$S04_WORKER_SMTP_DATABASE_NAME aa_rbac_closure_s04_worker_smtp_
$S04_WORKER_SHUTDOWN_DATABASE_NAME aa_rbac_closure_s04_worker_shutdown_
$S04_RECOVERY_FINALIZATION_DATABASE_NAME aa_rbac_closure_s04_recovery_finalization_
$S04_WORKER_INELIGIBLE_DATABASE_NAME aa_rbac_closure_s04_worker_ineligible_
$S04_WORKER_DATABASE_ACK_DATABASE_NAME aa_rbac_closure_s04_worker_database_ack_
$S04_WORKER_QUEUE_PROGRESS_DATABASE_NAME aa_rbac_closure_s04_worker_queue_progress_
$S04_WORKER_DECRYPTION_RECOVERY_DATABASE_NAME aa_rbac_closure_s04_worker_decryption_recovery_
$S04_WORKER_NEAR_EXPIRY_DATABASE_NAME aa_rbac_closure_s04_worker_near_expiry_
EOF
    if (( cleanup_status != 0 )); then
      printf '%s\n' 'One or more S04 disposable databases could not be removed' >&2
    fi
    if (( test_status != 0 )); then exit "$test_status"; fi
    if (( cleanup_status != 0 )); then exit "$cleanup_status"; fi
  }
  trap cleanup_s04_worker_databases EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  cargo test --locked --manifest-path apps/api/Cargo.toml --lib 's04_worker_' -- \
    --ignored --test-threads=8 --nocapture
)
```

The exit trap drops only the eight validated case databases whether Cargo
succeeds, fails, or is interrupted. It uses the same literal loopback host and
port as the URLs and the private cleanup password file only for `dropdb`; no
cleanup credential is passed to tests. If static identity preflight fails,
Cargo and cleanup do not run; correct the private configuration and review the
exact disposable database names before retrying. Confirm the trap reports no
cleanup error and that no `aa_rbac_closure_s04_*` database remains before
reusing the native cluster.

## Validate and start

From the root, check the Web and API with the locked dependencies:

```bash
pnpm --filter web run typecheck
pnpm --filter web run build
cargo build --locked --manifest-path apps/api/Cargo.toml --bin api
```

Start Web and API in separate terminals. The API loads its private `.env` from
its working directory; neither normal startup command runs API migrations.

```bash
pnpm --filter web run dev
```

```bash
cd apps/api
cargo run --locked --bin api
```

Check `http://127.0.0.1:3000/api/health`,
`http://127.0.0.1:3000/api/health/db`, and
`http://localhost:3001/api/health`. Open `http://localhost:3001` in a browser.
Stop only these foreground processes with Ctrl-C when finished.

Email delivery starts disabled. To exercise verification/recovery, configure
`EMAIL_PROVIDER=smtp` and your SMTP settings from the template; loopback-only
Mailpit may use development plaintext SMTP without authentication. C14
administrative recovery is available when `PASSWORD_RESET_TOKEN_TTL_MINUTES` is
at least 3; public recovery keeps the selected TTL and C15 email verification
is unaffected. The worker still cancels a queued token if 150 seconds or less
remain before SMTP. Google
OAuth and Turnstile start disabled and require your own provider setup and
matching callback/site settings before real provider flows work. S04 supports
PostgreSQL-only operation: keep `REDIS_ENABLED=false`; no Redis service is used
by S04. Production secret-file, trusted proxy, audit retention, and deployment
setup are separate from this development guide.

PostgreSQL references: [role membership](https://www.postgresql.org/docs/19/sql-grant.html)
and [default privileges](https://www.postgresql.org/docs/19/sql-alterdefaultprivileges.html).
Sharp reference: [custom libvips selection](https://sharp.pixelplumbing.com/install/#custom-libvips).
