# Local production-like validation

Use this mode when native development has passed and the test needs container
DNS, private Web → API networking, independent PostgreSQL services, HTTPS,
session cookies, or a reverse-proxy hop.

## Topology

```text
Browser
   ↓ https://app.localhost:3443
host Caddy
   ↓ http://127.0.0.1:3101
web container :3001
   ↓ api:3000
api container :3000
   ├── auth-postgres-dev:5432
   └── web-postgres-dev:5432 (through Web server runtime)
```

Caddy is a local reverse-proxy approximation. It is not Cloudflare and does not
by itself prove Cloudflare headers, public OAuth callbacks, or Turnstile
hostname behavior.

## Start the stack

Use the development Compose instructions in
[`development.md`](development.md), then set the deployment origin values before
starting for Caddy mode:

```text
DEV_BROWSER_ORIGIN=https://app.localhost:3443
DEV_AUTH_ORIGIN=https://app.localhost:3443/api/auth
DEV_API_CORS_ORIGIN=https://app.localhost:3443
DEV_OAUTH_REDIRECT_URL=https://app.localhost:3443/api/bff/auth/oauth/google/callback
```

Keep the Web publication at `3101` unless the Caddy upstream is changed too.
Render the Compose configuration again and verify that only development files,
network, volumes, and ports are present.

## Caddy

Copy the example for local use or pass it directly to Caddy. Export the Web
publication if it is not `3101`:

```bash
export DEV_WEB_PORT=3101
caddy validate --config Caddyfile.development.example --adapter caddyfile
caddy run --config Caddyfile.development.example --adapter caddyfile
```

PowerShell:

```powershell
$env:DEV_WEB_PORT = '3101'
caddy validate --config Caddyfile.development.example --adapter caddyfile
caddy run --config Caddyfile.development.example --adapter caddyfile
```

The example uses `app.localhost`, HTTP port `3080`, HTTPS port `3443`, and a
local Caddy CA. If the hostname does not resolve to loopback on the target
machine, add a hosts entry for `127.0.0.1 app.localhost` and verify it.

Test both paths:

```bash
curl -I http://app.localhost:3080
curl --fail https://app.localhost:3443/api/health
```

The first request should redirect to HTTPS. The second proves Web liveness, not
API or database readiness; check API `/api/health/db` separately from the
development network.

## Certificate trust

Caddy creates its local certificate authority in the environment where Caddy
runs. Trust it there for CLI clients. When Caddy runs in WSL, also export/import
the root CA into the Windows certificate store used by the browser. A browser
that uses its own trust store may need a separate import.

Use `caddy trust` in the Caddy environment when permitted. Do not disable TLS
verification in the browser as the normal procedure. Record the actual Caddy
data directory/root certificate path reported by the installed Caddy version;
do not copy a guessed Linux path into Windows instructions.

## Cookies and proxy checks

Verify in the browser:

- Auth.js cookie has the HTTPS secure prefix and expected path/domain;
- challenge cookie remains `httpOnly`, `Secure`, `SameSite=Lax`, path `/`, and
  its short lifetime;
- login, reload, CSR navigation, refresh, logout, and session loss behave
  consistently;
- SSR HTML and first client render do not produce hydration warnings.

For ordinary local Caddy testing, keep `APP_ENV=development` and
`local-development` client-IP mode. If testing `trusted-header`, inspect the
actual direct Caddy-to-Web peer first and configure only its development CIDR.
Do not trust Cloudflare’s published ranges as a substitute for the direct peer
that the Web process actually sees.

## Final-image validation

Hot development containers and final production-like images answer different
questions. For final-image validation, use the existing production Containerfiles
with a separate development project, non-production environment files, and a
dedicated network/volume set. Validate Web liveness, API liveness, API DB
readiness, SSR, cookies, and authentication without reusing production services.

Never modify the production Compose file or image tag to make this mode work.

## References

- [Caddy automatic HTTPS and local CA](https://caddyserver.com/docs/automatic-https)
- [Caddy running and Windows certificate trust](https://caddyserver.com/docs/running)
