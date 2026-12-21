# Development testing

Run tests in the lowest environment that exercises the behavior, then promote
to local Podman/Caddy or dedicated Cloudflare QA only when that boundary is part
of the test.

## Static checks

From the repository root:

```bash
pnpm lint
pnpm typecheck
pnpm build
```

For the API:

```bash
cd apps/api
cargo check
cargo test
```

Run these against development dependencies or isolated temporary validation
containers. Do not install tooling into or rebuild a production runtime.

## Database schema validation

PostgreSQL 19 is required for API and Web, including canonical snapshots.
The schema tool uses native Cargo/psql and pnpm `12.25.1` for the existing Web
migration runner.
Prepare four distinct empty task-owned `aa_rbac_*` canonical/snapshot databases
and private credentials using the [snapshot environment contract](../schemas/api/README.md).
No ordinary development accounts or databases are validation targets.

```bash
scripts/database-schema-bootstrap generate --native --all --dump-container postgre
scripts/database-schema-bootstrap validate-static
```

`--dump-container postgre` requires explicit authorization to use read-only
clients in that existing server; omit it when matching host `pg_dump` 19 is
available. The helper verifies endpoint/identity/version and creates no database,
role, network or container. It reads no dotenv file and installs no dependencies.

Reset only those task-owned pairs to empty between independent runtime commands:

```bash
scripts/database-schema-bootstrap validate-fresh --native --all --dump-container postgre
scripts/database-schema-bootstrap check-drift --native --all --dump-container postgre
```

The checks retain the complete global API/Web gate. API has 21 application
tables plus `_sqlx_migrations`, `pgcrypto`, 29 foreign keys and exactly 29
successful canonical migration rows. Web has exactly three tables, two empty
application tables, and six canonical migration versions `000` through `005`.
Both snapshot-only paths must contain zero migration rows and application rows.

Independent empty canonical and snapshot-restored targets must produce identical
complete normalized schema dumps. Snapshot-only targets never replay canonical
migrations afterward. Generation validates and independently restores each
candidate before any snapshot is replaced; fingerprints use sorted
repository-relative migration paths and contents. A marker edit alone is not a
valid correction. `--api`/`--web` scopes are available without relaxing the
selected schema's assertions. Missing resources are reported as preconditions.

Schema commands do not start application servers. Perform the separately
authorized native health/readiness and authentication checks below against their
appropriate environment; schema equality does not prove runtime privileges or
application behavior. Remove only task-owned resources after collecting evidence.

## Health and readiness order

1. Web `/api/health`.
2. API `/api/health`.
3. API `/api/health/db`.
4. Redis health is outside the S04 path; S04 requires `REDIS_ENABLED=false`.
5. Web → API service DNS or native host URL.
6. BFF/API trust chain for an authenticated route.

Health success alone does not prove authentication, cookies, CORS, or proxy
trust.

## Authentication matrix

| Flow | Can be local? | External requirement | Checks |
| --- | --- | --- | --- |
| Password login | Yes | None | BFF request, origin, session cookie, redirect, reload. |
| Registration | Yes | SMTP for real mail; Turnstile if enabled | Challenge cookie, log/SMTP delivery, verification redirect, no token leakage. |
| Sessions/refresh/logout | Yes | None | Refresh rotation, cookie persistence, logout cleanup, revoked session. |
| 2FA/TOTP | Yes | Separate generated TOTP key and authenticator app | Enrollment, confirmation, challenge, recovery, expiry, final session. |
| Email verification | Yes with `EMAIL_PROVIDER=log` or controlled disabled path | SMTP for real mailbox | TTL, resend cooldown, terminal cleanup, cookie behavior. |
| OAuth | Usually no realistic provider test on plain localhost | Dedicated client, exact callback registration, Internet | State, callback, cancellation, account conflict, 2FA branch, session. |
| Turnstile | Yes only disabled or provider-approved test credentials | Dedicated key/secret and allowed hostname | Site key, hostname, secret, canonical IP, expiry/duplicate rejection. |

`EMAIL_PROVIDER=log` is development-only. Do not copy OAuth, SMTP, Turnstile,
JWT, Auth.js, TOTP, or database secrets from production.

Administrative recovery (C14) shares `PASSWORD_RESET_TOKEN_TTL_MINUTES` with
public password reset. A value below 3 minutes makes C14 unavailable without
changing the public reset lifetime; C15 email verification is unaffected.
Three minutes is the smallest whole-minute setting above the worker's strict
150-second send and recipient-use budget. The worker checks each token against
authoritative database time and cancels it if 150 seconds or less remain.
S04 requires `REDIS_ENABLED=false`; any other value is rejected before Redis
connections are opened.

Run the C14 boundary unit test and OpenAPI contract test directly:

```bash
cargo test --locked --manifest-path apps/api/Cargo.toml --lib \
  administrative_recovery_ttl_boundary_matches_worker_send_and_use_budget
cargo test --locked --manifest-path apps/api/Cargo.toml \
  --test rbac_admin_openapi s04_durable_mail_contract_and_public_dispatch_states
```

Run the ignored C14 HTTP acceptance regression only with a fresh isolated API
database prepared as described in `native-setup.md`:

```bash
cargo test --locked --manifest-path apps/api/Cargo.toml --lib \
  s04_http_acceptance_is_atomic_authorized_single_use_and_shared_with_public_reset_budget \
  -- --ignored --test-threads=1
```

## Cookie validation

Test all three schemes where supported:

| Scheme | Environment | Validate |
| --- | --- | --- |
| HTTP localhost | Windows native, WSL2 native, private local | Auth.js cookie name, Secure behavior, challenge cookie, reload. |
| HTTPS local | Podman + Caddy | Local CA, secure cookie prefix, redirect, session persistence. |
| HTTPS public | Cloudflare QA | Public TLS, external callback, proxy headers, secure cookie. |

The challenge cookie is currently always `Secure`, `httpOnly`, `SameSite=Lax`,
path `/`, and short-lived. If HTTP localhost rejects it, use local HTTPS and
record the limitation; do not weaken production cookie behavior.

## Nuxt SSR/CSR protocol

For public, protected, and challenge routes:

1. direct URL load;
2. browser reload;
3. authenticated and unauthenticated SSR;
4. real CSR navigation;
5. back and forward;
6. session refresh, logout, and confirmed session loss.

Check for hydration warnings, page errors, Vue/Nuxt errors, redirect loops,
duplicate layouts/forms, stale private state, and duplicated shared requests.
SSR challenge/session state must remain request-local. Turnstile is browser-only
and must not determine the SSR DOM. Do not disable SSR or hide a whole page
behind `ClientOnly` to silence a failure.

When inspecting network traffic, verify request cookies are forwarded during SSR
and multiple upstream `Set-Cookie` values are preserved. Never print cookie
values, tokens, OAuth state, recovery codes, or private upstream responses.

## HMR and final-image tests

The development Compose stack validates `edit → refresh → validate` with source
mounts and Nuxt HMR. Restart the API after Rust edits unless a reload tool is
deliberately configured.

Final-image validation uses the existing production-style Containerfiles in a
separate development project and database/network/volume set. It validates the
artifact, not HMR. Never use the production project for image validation.

## Browser automation

Any Playwright run must receive environment-specific base URL, origin, and test
credentials through private environment variables. Existing local tests with
hardcoded production Origin/Cloudflare headers must not be run against local or
QA until parameterized.

## Redaction and cleanup

Keep logs bounded. Redact passwords, database URLs with credentials, cookies,
tokens, provider state, Turnstile values, and personal data. Disposable probes
must use `--rm`; cleanup must be scoped to the development project.

## Auth essential-test profiles

The root commands select four deliberately separate profiles. They are strict
contracts: a selected dependency or test that is unavailable is a profile
failure, not a green skip. Each command writes the latest sanitized result to
`reports/essential-test-profiles-execution-report.md` and prints executed,
failed, skipped, and Not Applicable counts.

```bash
pnpm test:auth:local
pnpm test:auth:local:extended
pnpm test:auth:production:smoke
pnpm test:auth:production:provider
```

`test:auth:local` starts the development-only OIDC provider on the local host,
starts/reuses the development Compose API/Web/PostgreSQL stack, and requires
all four containers plus Web, AuthServer, PostgreSQL, local provider, and
OAuth-capability preflight to be healthy. The browser path is real:
Browser → Web → BFF → AuthServer → PostgreSQL. Email is `EMAIL_PROVIDER=log`
only in the development API, with a non-empty `EMAIL_FROM`; this lane requires
Turnstile to be disabled and binds the local provider port to loopback. The
code helper reads one fresh matching
`email_sensitive` event by template and recipient hash; it never queries the
database for a raw code and it is rejected for production profiles.

The local provider is a development/test seam only. Its discovery document,
authorization-code endpoint, PKCE S256 verifier, nonce, signed RS256 ID token,
JWKS, UserInfo, and OAuth-plus-2FA branch are exercised through the real Web
and BFF callback. `GOOGLE_OIDC_DISCOVERY_URL` and
`GOOGLE_OAUTH_USERINFO_URL` accept local HTTP values only with
`APP_ENV=development`; production startup requires the pinned Google values
even when Google OAuth is disabled. The local runner refuses production
provider credentials and never changes production configuration.

`test:auth:local:extended` reuses explicit deep Rust integration/unit selectors
for email, OAuth, password reset, 2FA, users.status, rate limits, and related
security boundaries, plus the corresponding Web Auth/security directories. It
does not discover the unrelated Web test tree or duplicate the daily browser
flow suite. Harness-level `ignored`/`skipped` results, provider-test skip text,
and a selector that executes zero tests are failures in this profile.

`test:auth:production:smoke` accepts only an HTTPS public target with an
explicit `AUTH_TEST_TARGET_ENV` of `production`, `qa`, or `staging`, and an
exact hostname in `AUTH_TEST_PRODUCTION_ALLOWED_HOSTS`. It checks public Web
health, HSTS/security headers, OpenAPI/Swagger unavailability,
CORS/origin behavior, edge client-IP fail-closed behavior, browser reload and
hydration, real-origin cookie flags when optional synthetic credentials are
provided, and an optional private AuthServer boundary probe. It does not use
Google, Turnstile, SMTP, a mailbox, or a mock login provider.

`test:auth:production:provider` is the real-provider acceptance profile. It
requires `AUTH_TEST_PROVIDER_MODE=real`, a dedicated synthetic account, a
dedicated HTTPS mailbox adapter, the declared Google login mode, and an
explicit Turnstile mode. The mailbox adapter contract is documented in
`tests/auth/support/mailbox-adapter.ts`; it returns fresh messages for a
recipient/template query and must not log message bodies or credentials. If a
mailbox is unavailable, `AUTH_TEST_MANUAL_PROVIDER_ACCEPTANCE=true` explicitly
selects manual acceptance and the automated email items are reported as Not
Applicable. A provider disabled by target configuration is likewise N/A only
when explicitly declared (for example `AUTH_TEST_GOOGLE_DISABLED=true`). No
production profile accepts the local OIDC provider, logged email codes, fake
mailbox data, or synthetic Turnstile responses.

Use the sanitized variable names in `env-example/.env.auth-test.example` as a
starting point. Keep values outside the repository and do not save them in the
execution report, Playwright traces, shell history, or CI artifacts.

## Isolated authentication closure mode

The `password_update_access`, `users_status_enforcement` and
`two_factor_enrollment_security` integration suites support a restricted
closure mode through `apps/api/tests/support/auth_closure.rs`. Use this mode
only with an expressly authorized task-owned PostgreSQL database and synthetic
fixtures; never select an ordinary development or shared database. Prepare the
canonical schema and three distinct task-owned identities: a controlled setup
login that can explicitly select the isolated object owner, a separate owner
of the isolated objects, and a restricted runtime login. Only setup/owner may
install or remove the test-only fault triggers, functions and marker sequences;
runtime must have the ordinary authentication rights needed by the suites
without schema CREATE, Owner-assignment writes, audit UPDATE/DELETE or
provisioning-function execution.

Supply every value below in a protected process environment, never in command
arguments, terminal output, shell history or a report:

- `AUTH_CLOSURE_ISOLATED=1` and `RBAC_TEST_ISOLATED=1`
- `TEST_SETUP_DATABASE_NAME`: the exact task-owned isolated database name
- `AUTH_CLOSURE_SETUP_ROLE`: the separate controlled setup login
- `AUTH_CLOSURE_OWNER_ROLE`: the isolated object owner selected by setup
- `AUTH_CLOSURE_RUNTIME_ROLE`: the restricted application login
- `TEST_SETUP_DATABASE_URL`: the setup login's private connection URL
- `DATABASE_URL`: the runtime login's private connection URL

The database and all three role names must begin with `aa_rbac_closure_` and
have a nonempty suffix containing only ASCII letters, digits or underscores. The URLs
must select the same literal loopback address and explicit port, name the exact
database and their respective login roles, and include passwords. The only
permitted URL query option is a single `sslmode=disable`; fragments are rejected.
Unset the ambient `PGHOST`, `PGHOSTADDR`, `PGPORT`, `PGUSER`, `PGPASSWORD`,
`PGDATABASE`, `PGOPTIONS`, `PGSERVICE`, `PGSERVICEFILE`, `PGPASSFILE`,
`PGSSLMODE`, `PGSSLROOTCERT`, `PGSSLCERT` and `PGSSLKEY` variables before the
run. The helper selects the owner on each setup connection, verifies both actual
identities and their common endpoint, and rejects an overly privileged runtime
role. Providing any closure-mode variable activates this fail-closed contract:
missing or mismatched prerequisites fail rather than using a shared credential.
The three TOTP fault-injection cases also refuse setup DDL unless both isolation
flags are `1`. Other cases retain their legacy non-closure path when no closure
variables are present; that path can load a default dotenv file and is not an
isolation guard. Follow the isolated-resource policy for every state-changing test.

After the isolated resources and protected environment are prepared, run the
selected suites with serial top-level cases:

```bash
cargo test --manifest-path apps/api/Cargo.toml --test password_update_access \
  --test users_status_enforcement --test two_factor_enrollment_security -- --test-threads=1
```

Collect only sanitized evidence and remove only resources created for that run.
The tests may create, update and delete synthetic account data and install
bounded fault-injection objects; do not run them against persistent user data.
TOTP fault tests use a unique sequence marker for each trigger. The marker
advances immediately before the injected failure and survives transaction
rollback, so setup can verify that the intended trigger fired; runtime has no
direct marker access in closure mode. Remove those task-owned markers with their test triggers
and functions.

## S01 administrative API integration tests

The PostgreSQL-backed S01 HTTP and OpenAPI integration cases are ignored by
default and require explicit opt-in. The three database-independent S01 OpenAPI
cases remain enabled in ordinary test runs. Ignored cases do not count as passed
integration tests.

Use native PostgreSQL 19 with `pgcrypto` in an explicitly authorized disposable
loopback cluster and database. Apply the current canonical API migrations and
prepare the distinct setup, owner and restricted runtime identities described in
[isolated authentication closure mode](#isolated-authentication-closure-mode).
Supply its isolation flags, role names, database name and private connection URLs
through a protected environment; the fixture fails closed if they are absent or
inconsistent. Never use a persistent or shared database, a real account, or an
unrestricted runtime role. The setup and runtime connections must identify the
same isolated database and loopback server, and the runtime role must satisfy
the fixture's privilege checks.

The HTTP suite also requires `S01_TEST_SERVER_LOG` to point to the private test
server log. Configure the task-owned server log to include backend PID, SQLSTATE
and statement text, and restrict the log to synthetic fixtures and task-owned
access. Its controlled deadlock case expects `deadlock_timeout` of `10s` on
setup connections and `1s` on runtime connections. Configure these only on the
isolated server or its task-owned roles, without changing production privileges.

After preparing the isolated resources, explicitly run the ignored cases with
serial top-level execution:

```bash
cargo test --locked --manifest-path apps/api/Cargo.toml \
  --test rbac_admin_http s01_ -- --ignored --test-threads=1
cargo test --locked --manifest-path apps/api/Cargo.toml \
  --test rbac_admin_openapi s01_ -- --ignored --test-threads=1
```

The HTTP suite runs bounded concurrent and fault-injection scenarios against
that isolated database. Inspect actual executed counts and failures, then remove
only task-owned databases, identities, credentials, server processes and logs.

## Isolated authentication fault fixtures

The password-reset and email-verification challenge suites use a restricted
runtime pool for application requests and ordinary DML. Their bounded fault
fixtures require a separate setup connection only to install and remove
transactional test triggers/functions.

Supply these values through private process environments:

- `RBAC_TEST_ISOLATED=1`
- `TEST_SETUP_DATABASE_NAME`: the exact authorized `aa_rbac_closure_*` database
- `DATABASE_URL`: that isolated database's ordinary runtime connection
- `TEST_SETUP_DATABASE_URL`: its controlled setup connection with the required DDL rights
- `REGISTRATION_OUTBOX_TEST_DATABASE_URL`: the isolated runtime connection when running registration worker library tests

The setup helpers compare actual database/server identity before DDL.
Registration workers separately require isolated intent and the exact
authorized database name before startup. They never fall back to a shared setup
credential or grant DDL to the runtime role. Temporary databases, identities and credentials must be uniquely
owned by the validation run and cleaned after evidence collection. Run these
state-changing suites against isolated resources, with serial top-level cases;
their bounded internal tasks exercise the required concurrent paths.
