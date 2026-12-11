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
clients. The application keeps Auth and Web in separate databases. Redis is
optional and disabled by the development template. Vite+ is not declared by this
workspace; use the existing Nuxt scripts.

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

The fresh API database must record 28 successful `_sqlx_migrations` entries,
ending at `20261204000002`. Web records six versions, `000` through `005`, in
`web_schema_migrations`. Verify those counts through the corresponding
migration connections before starting the services. Application tables start
empty, including `owner_assignment`.

## Grant the runtime permissions

Reconnect as the new cluster administrator with the earlier `psql` command and
run these grants after the migrations. They preserve the migration-defined
restricted administrative proof/function privileges.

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
Mailpit may use development plaintext SMTP without authentication. Google
OAuth and Turnstile start disabled and require your own provider setup and
matching callback/site settings before real provider flows work. Redis requires
its own native service and `REDIS_ENABLED=true` only when intentionally enabled.
Production secret-file, trusted proxy, audit retention, and deployment setup
are separate from this development guide.

PostgreSQL references: [role membership](https://www.postgresql.org/docs/19/sql-grant.html)
and [default privileges](https://www.postgresql.org/docs/19/sql-alterdefaultprivileges.html).
Sharp reference: [custom libvips selection](https://sharp.pixelplumbing.com/install/#custom-libvips).
