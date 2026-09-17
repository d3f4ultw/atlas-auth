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

The committed snapshots are generated from the canonical migrations and contain
structure only. Validate them with disposable PostgreSQL 16 resources:

```bash
scripts/database-schema-bootstrap validate-static
scripts/database-schema-bootstrap validate-fresh
scripts/database-schema-bootstrap check-drift
```

The checks assert that the API has 15 application tables plus
`_sqlx_migrations`, `pgcrypto`, the expected indexes/constraints/foreign keys,
and zero application rows. The Web database has exactly three total tables:
`app_user_profiles`, `user_preferences`, and `web_schema_migrations`; only the
two application tables must remain empty, while the migration table may contain
only its expected four metadata versions after migration.

The drift check compares both paths independently:

```text
empty database → canonical migrations
empty database → final schema snapshot
```

Their schema-only catalog dumps must match. The snapshot-only path must not run
the migration runner afterward. Validation must use uniquely named, disposable
development containers and must never reuse development Compose volumes or
production resources. Migration-history rows are the only permitted writes on
the canonical path; no users, sessions, tokens, OAuth state, profiles, or
preferences are seeded. The snapshot-only path must contain zero migration
history rows and zero application rows.

## Health and readiness order

1. Web `/api/health`.
2. API `/api/health`.
3. API `/api/health/db`.
4. API `/api/health/redis` when Redis is intentionally enabled.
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
