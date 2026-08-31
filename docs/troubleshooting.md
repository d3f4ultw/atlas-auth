# Troubleshooting

Use this order: **symptom → likely cause → safe check → correction boundary**.
Inspect effective development values by name/status, not by printing secrets.

| Symptom | Likely cause | Safe check | Correction boundary |
| --- | --- | --- | --- |
| Login fails or redirects incorrectly | Origin, Auth.js path, cookie scheme, post-auth route, or callback mismatch. | Compare `AUTH_ORIGIN`, `NUXT_PUBLIC_WEB_URL`, redirect status, cookie attributes, and `/dashboard`. | Change only the selected development environment. |
| Browser cannot call API | CORS mismatch or an unintended direct-browser API path. | Prefer BFF; compare exact browser origin with `CORS_ALLOWED_ORIGINS`. | Change development CORS only. |
| API rejects BFF/proxy request | Wrong direct peer/CIDR, missing canonical header, or wrong mode. | Inspect network/peer; verify BFF `X-Auth-Client-IP`; inspect the API BFF CIDR separately. | Derive narrow development CIDRs; never broaden production. |
| Works locally but not in containers | `localhost` namespace or missing Compose DNS. | Resolve `api`, `auth-postgres-dev`, and `web-postgres-dev` inside the development network. | Use service DNS only inside containers. |
| Works in containers but not browser | Published port, firewall, origin, or CORS. | Check `podman port`, host listener, and browser-host health request. | Change development publication/origins only. |
| Session disappears | Secure/host/path/domain mismatch or missing Auth.js finalization. | Inspect cookie names/attributes and reload; never print values. | Use HTTPS local mode if Secure HTTP behavior fails. |
| OAuth callback rejected | Provider registration points at API route or wrong hostname/path. | Compare provider registration with `/api/bff/auth/oauth/google/callback`. | Register a dedicated development/QA callback. |
| Turnstile rejected | Hostname/site key/secret mismatch or expired token. | Compare browser hostname, public key, API secret, enabled flags, and Siteverify reachability. | Use a dedicated development/QA pair. |
| PostgreSQL connection refused | Tunnel down, port collision, wrong remote port, or wrong namespace. | `pg_isready`, `Test-NetConnection`, `podman port`, and safe identity query. | Correct the development endpoint only. |
| PostgreSQL works on VPS but not PC | SSH binding/destination or local URL points to a container-only name. | Use `127.0.0.1:<local-port>` and verify the selected dev database identity. | Do not tunnel production. |
| Cloudflare changes behavior | Different proxy hop or forwarded header chain. | Compare loopback/public route and actual Web direct peer. | Change dedicated QA Tunnel/CIDRs only. |
| Works in WSL curl but not Windows browser | WSL forwarding, Windows firewall, hostname, or port owner. | Run the same URL with PowerShell and browser; inspect WSL listener. | Fix WSL/Windows exposure, not application trust. |
| Windows localhost works but container cannot reach host | Host gateway/alias unsupported or host service bound to the wrong interface. | Verify alias resolution and TCP reachability from the dev network. | Prefer `postgres-dev`; do not assume an alias. |
| Container reaches API but Windows browser cannot reach Web | Published host port not reachable. | Check `podman port` and `Invoke-WebRequest`. | Change only dev published ports/firewall. |
| Local HTTPS warning | Caddy CA is not trusted by the client. | Trust Caddy in its runtime environment; import WSL/container root CA into Windows. | Do not disable TLS verification globally. |
| Caddy trusted in WSL but browser rejects it | Trust exists only inside WSL. | Import the WSL Caddy root into Windows/browser trust. | Keep Caddy CA local and separate. |
| SSH tunnel works from WSL but container DB fails | Container’s localhost is itself; host route is unverified. | Test the verified host route; prefer local PostgreSQL. | Never bind SSH to `0.0.0.0` as a shortcut. |
| Native Nuxt cannot resolve `api` | `api` exists only in Compose DNS. | Use native `localhost:<published-api-port>` or run Web in Compose. | Keep host/container URLs separate. |
| OAuth works through Cloudflare but not Caddy | External provider requires public callback/hostname. | Check provider registration and use Cloudflare only for that test. | Do not modify production callback. |
| Localhost works but custom hostname fails | Origins, hosts entry, CA, or cookie host mismatch. | Change origin fields together and inspect certificate/cookie host. | Use a dedicated local/QA origin. |
| Windows and WSL bind the same port | Host port collision. | Inspect listeners in both environments. | Assign distinct development ports. |

## Safe checks

```bash
podman ps --format '{{.Names}}\\t{{.Status}}\\t{{.Ports}}'
podman network inspect <development-network>
podman inspect <development-container>
curl --fail http://127.0.0.1:<web-port>/api/health
curl --fail http://127.0.0.1:<api-port>/api/health/db
```

PowerShell equivalents:

```powershell
Get-NetTCPConnection -State Listen
Invoke-WebRequest http://127.0.0.1:<web-port>/api/health
Test-NetConnection 127.0.0.1 -Port <port>
```

Do not dump full environment files or unrestricted logs. Do not run these
commands against production using development values.
