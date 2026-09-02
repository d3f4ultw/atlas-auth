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

The checks assert that the API has 14 application tables plus
`_sqlx_migrations`, `pgcrypto`, the expected indexes/constraints/foreign keys,
and zero application rows. The Web database has exactly three total tables:
`app_user_profiles`, `user_preferences`, and `web_schema_migrations`; only the
two application tables must remain empty, while the migration table may contain
only its expected four metadata versions after migration.

The drift check compares both paths independently:

```text
empty database → canonical migrations
empty database → schema snapshot → canonical migrations
```

Their schema-only catalog dumps must match. Validation must use uniquely named,
disposable development containers and must never reuse development Compose
volumes or production resources. Migration-history rows are the only permitted
post-migration writes; no users, sessions, tokens, OAuth state, profiles, or
preferences are seeded.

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
