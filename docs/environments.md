# Development environments

This repository supports several deliberately separate ways to run the same
Web/BFF and Rust API. Choose the smallest environment that exercises the
behavior under test.

| Mode | Use it for | Browser path |
| --- | --- | --- |
| Windows native | Fast UI/API iteration without Linux | Windows Browser → Nuxt → Rust API |
| WSL2 native | Linux tooling on Windows | Windows Browser → WSL Nuxt/Rust |
| Linux native | Fast development on Linux | Browser → local Nuxt/Rust |
| Local Podman | Isolated full integration | Browser → Web → API → two dev PostgreSQL services |
| Local Podman + Caddy | Local HTTPS, cookies, and proxy behavior | Browser → Caddy → Web → API → dev databases |
| Cloudflare QA | Public HTTPS, OAuth, Turnstile, Cloudflare headers | Cloudflare → cloudflared → Caddy/Web → API |
| VPS QA | Persistent isolated staging/integration | QA hostname or SSH → isolated QA stack |
| Production | Real service operations only | Production ingress → production stack |

Production is not a development dependency. Never change production origins,
CORS, trust CIDRs, ports, volumes, databases, secrets, or Cloudflare routing to
make another mode pass.

## Common architecture

```text
Browser
  │ same-origin request and Auth.js cookies
  ▼
Nuxt/Nitro Web + BFF
  │ NUXT_AUTH_SERVER_BASE_URL
  ▼
Rust AuthServer API
  │ DATABASE_URL
  ▼
auth PostgreSQL

Nuxt server-only profile/preferences connection
  │ NUXT_WEB_DB_URL
  ▼
web PostgreSQL
```

The browser normally calls `/api/bff/*`. It must not be configured with a
direct browser-to-API URL for ordinary authentication. API CORS remains
configured for deliberate direct API tests and must match the browser origin
exactly: scheme, host, and port; no path.

`AUTH_ORIGIN` is the Auth.js origin and must end with `/api/auth`.
`NUXT_PUBLIC_WEB_URL` is the browser origin and must not include that path.
`NUXT_PUBLIC_POST_AUTH_ROUTE` is an internal path, normally `/dashboard`.

Development templates are stored in `env-example/`. Copy the Web and API
templates into `apps/web/.env` and `apps/api/.env`, and copy
`.env.deployment.development.example` into the repository root as
`.env.deployment.development`. The resulting `.env` files contain local values
and must not be committed.

## Environment matrix

The values below are examples. Keep all values for one row consistent.

| Setting | Windows native | WSL2/Linux native | Local Podman | Local HTTPS | Cloudflare QA | VPS QA | Production |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Browser URL | `http://localhost:3001` | `http://localhost:<port>` | `http://localhost:3101` | `https://app.localhost:3443` | `https://<qa-host>` | private/public QA origin | production origin |
| `AUTH_ORIGIN` | browser URL + `/api/auth` | browser URL + `/api/auth` | `http://localhost:3101/api/auth` | `https://app.localhost:3443/api/auth` | `https://<qa-host>/api/auth` | QA origin + `/api/auth` | production origin + `/api/auth` |
| `NUXT_PUBLIC_WEB_URL` | browser URL | browser URL | `http://localhost:3101` | `https://app.localhost:3443` | `https://<qa-host>` | QA browser origin | production browser origin |
| Web → API | `http://localhost:3000` | native API host/port | `http://api:3000` | `http://api:3000` | `http://api:3000` | private API DNS | production API DNS |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3001` | exact browser origin | `http://localhost:3101` | `https://app.localhost:3443` | `https://<qa-host>` | exact QA origin if direct API calls are tested | production origin |
| Provider OAuth callback | browser URL + `/api/bff/auth/oauth/google/callback` | same | same | same | `https://<qa-host>/api/bff/auth/oauth/google/callback` | dedicated QA callback | registered production callback |
| API OAuth callback | internal `/auth/oauth/google/callback` | same | same | same | same | same | same |
| BFF client-IP mode | `local-development` | `local-development` | local mode or inspected proxy mode | local mode or inspected proxy mode | `trusted-header` | based on QA ingress | `trusted-header` |
| API client-IP mode | `local-development` | `local-development` | local mode or inspected Web peer | local mode or inspected Web peer | `trusted-header` | based on QA Web peer | `trusted-header` |
| AuthServer DB | local or tunnel | local or tunnel | `auth-postgres-dev:5432` | `auth-postgres-dev:5432` | isolated QA DB | isolated QA DB | production DB |
| Web DB | separate dev DB | separate dev DB | `web-postgres-dev:5432` | `web-postgres-dev:5432` | isolated QA DB | isolated QA DB | separate production Web DB |

## Windows, WSL, and container localhost

These are different network namespaces:

```text
Windows 127.0.0.1  = Windows host and its WSL/Podman port-forwarding behavior
WSL 127.0.0.1      = selected WSL distribution
Container 127.0.0.1 = that one container
```

An API at `localhost:3000` is usable by native Nuxt only when the API is a
native process or its container port is published to the host. A container
named `api` is resolvable only from containers attached to the same development
network.

On Windows, Podman runs Linux containers inside a Podman machine; inspect the
active provider and connection before using commands. On WSL, the development
distribution and Podman Desktop’s machine may be different WSL environments.
Verify both the WSL-side request and the Windows browser request.

## Podman network and trust boundaries

Render the development Compose file, then inspect the actual network. Do not
copy a production subnet or guess a CIDR:

```bash
podman compose --env-file .env.deployment.development \
  -p atlas-auth-development \
  -f compose.development.yaml config
podman network inspect atlas-auth-development-network
podman inspect <web-container> <api-container> \
  --format '{{range $name, $v := .NetworkSettings.Networks}}{{$name}} ip={{$v.IPAddress}} gateway={{$v.Gateway}} aliases={{$v.Aliases}}{{"\n"}}{{end}}'
```

There are two independent trust boundaries:

```text
Browser → Caddy/Cloudflare [direct peer P1] → Web/BFF
Web/BFF [direct peer P2] → Rust API
```

- `NUXT_TRUSTED_INGRESS_CIDRS` trusts only Web’s direct ingress peer and then
  accepts one valid `Cf-Connecting-Ip` value.
- `AUTH_TRUSTED_BFF_CIDRS` trusts only the API’s direct Web/BFF peer and then
  accepts the BFF-generated `X-Auth-Client-IP` value.

`local-development` uses the direct socket peer and is valid only with
`APP_ENV=development`. `trusted-header` requires a non-empty, narrow CIDR list.
Never solve a trust failure with `0.0.0.0/0`, `::/0`, all private ranges, or an
unreviewed host network.

## Health and readiness

| Endpoint | Meaning |
| --- | --- |
| Web `GET /api/health` | Web liveness only. |
| API `GET /health` or `/api/health` | API liveness only. |
| Web `GET /api/health/ready` | Checks configuration of challenge cookie names and derived names. Returns 503 for missing or invalid configuration. Does not probe dependencies. |
| API `GET /api/health/db` | PostgreSQL readiness using `SELECT 1`. |
| API `GET /api/health/redis` | Redis is disabled, connected, or unavailable. |

Health routes bypass client-IP enforcement. A passing health endpoint does not
prove that the BFF trust chain is configured.

## Production boundary

The active production Compose contract uses production environment files, an
external production network, production service identities, and external
PostgreSQL. It is not the development stack. Do not run the production deploy
script for local or QA work. Development cleanup must be project-scoped and
must never remove production volumes or services.
