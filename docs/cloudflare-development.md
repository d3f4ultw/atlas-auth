# Cloudflare development and QA

Cloudflare Tunnel is optional. It is not part of the default development
Compose stack.

## When it is unnecessary

Use native loopback or local Podman/Caddy for ordinary UI work, SSR/CSR checks,
local password login, sessions, API work, migrations, and local database tests.

## When it is needed

Use a dedicated QA hostname only when the test requires:

- public HTTPS;
- an external Google OAuth callback;
- Turnstile hostname validation;
- real `Cf-Connecting-Ip` behavior;
- Cloudflare ingress/proxy behavior.

Never use the production hostname or production Tunnel configuration to test a
development change.

## Windows

Run the separately installed `cloudflared.exe` from PowerShell and point its
dedicated development ingress at the local Caddy/Web endpoint. A typical
operator-owned command is:

```powershell
cloudflared.exe tunnel --config .\private\cloudflared.development.yml run <development-tunnel-name>
```

Keep the config, Tunnel credentials, and hostname outside the repository. Verify
the Windows browser URL, the dedicated hostname, and the expected Caddy
upstream before testing OAuth.

## WSL/Linux

Run `cloudflared` inside WSL or Linux and point its dedicated ingress at the
local Caddy/Web endpoint:

```bash
cloudflared tunnel --config ./private/cloudflared.development.yml run <development-tunnel-name>
```

Verify the route from the same environment, then verify the public hostname
from the browser. Do not assume that a WSL loopback listener and a Windows
listener are the same endpoint.

## Environment contract

For a public QA hostname, set all of these together in the QA-only environment:

```text
AUTH_ORIGIN=https://<qa-host>/api/auth
NUXT_PUBLIC_WEB_URL=https://<qa-host>
CORS_ALLOWED_ORIGINS=https://<qa-host>
GOOGLE_OAUTH_REDIRECT_URL=https://<qa-host>/api/bff/auth/oauth/google/callback
GOOGLE_SENSITIVE_REAUTH_REDIRECT_URL=https://<qa-host>/api/bff/auth/2fa/sensitive/google/callback
NUXT_PUBLIC_TURNSTILE_SITE_KEY=<dedicated QA site key>
TURNSTILE_SECRET_KEY=<dedicated QA secret>
```

Google must redirect to the Nuxt BFF callback. The API’s
`/auth/oauth/google/callback` is an internal server-to-server route.

Turnstile’s site key/secret pair must be registered for the browser hostname.
Use a dedicated QA pair; never copy production credentials.

## Client-IP trust chain

The Web direct peer is the process that actually connects to Web: cloudflared,
Caddy, a host gateway, or a Podman peer depending on placement. It is not
automatically the public Cloudflare IP range. Inspect the direct peer and set
only the corresponding QA `NUXT_TRUSTED_INGRESS_CIDRS`.

The API direct peer is the Web/BFF container or process. Set only the
corresponding QA `AUTH_TRUSTED_BFF_CIDRS`. Keep the two lists separate.

The proxy must own the canonical client-IP header. A browser-supplied
`Cf-Connecting-Ip` must not be accepted as evidence of the real client. Verify
an untrusted direct request fails closed before relying on the public path.

## Cloudflare versus Caddy

Caddy provides local TLS and reverse-proxy behavior. Cloudflare adds public DNS,
external TLS, an ingress hop, and provider-visible callback/hostname behavior.
A passing Caddy test is not a passing Cloudflare test; a passing Cloudflare test
does not prove the local CA or native localhost path.
