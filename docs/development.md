# Development workflow

Use the native workflow for fast edits and the Podman workflow when container
networking, two PostgreSQL services, health checks, or final artifacts matter.

## Requirements

- Node.js `>=20` and pnpm `11.4.0`;
- Rust stable for native API work;
- PostgreSQL client tools (`psql`, `pg_isready`) for database checks;
- Podman and a Compose provider for local containers;
- OpenSSH for VPS database tunnels;
- optional Caddy for local HTTPS;
- optional `cloudflared`/`cloudflared.exe` for external QA only.

Redis is optional and disabled by default. The development Compose workflow
does not require host `sqlx-cli`: the API development image runs its embedded
SQLx migration command, and the Web development image runs the existing Web
migration runner before starting the application.

## First clone

Install dependencies from the repository root:

```bash
pnpm install
```

For native Web/API processes, copy the development examples into the locations
loaded by each process and replace the local-only secret placeholders:

```bash
cp env-example/.env.web.development.example apps/web/.env
cp env-example/.env.api.development.example apps/api/.env
```

The native examples use `localhost:3001` for Web and loopback PostgreSQL
publications `15433`/`15434`. Change those database URLs if using native
PostgreSQL on another port or an SSH tunnel. Never copy a production `.env`.

## Windows native

This mode does not require WSL.

PowerShell:

```powershell
Copy-Item env-example/.env.web.development.example apps/web/.env
Copy-Item env-example/.env.api.development.example apps/api/.env
pnpm install
pnpm --filter web dev
```

In a second PowerShell window:

```powershell
Push-Location apps/api
cargo run
Pop-Location
```

Open `http://localhost:3001`. Verify the API and database ports before starting
the processes:

```powershell
Test-NetConnection 127.0.0.1 -Port 3000
Test-NetConnection 127.0.0.1 -Port 15433
Invoke-WebRequest http://127.0.0.1:3000/api/health
```

Use Windows OpenSSH for the remote database path; see
[`postgres-development.md`](postgres-development.md). Install Caddy for
Windows only when HTTPS/proxy behavior is being tested. Install
`cloudflared.exe` only for a dedicated external QA hostname.

## WSL2 native

Keep the repository in the WSL Linux filesystem, for example under
`~/src/atlas-auth-demo`, for normal Node/Rust and HMR performance. Install
Node/pnpm, Rust, and OpenSSH inside the selected WSL distribution.

Bash inside WSL:

```bash
cp env-example/.env.web.development.example apps/web/.env
cp env-example/.env.api.development.example apps/api/.env
pnpm install
pnpm --filter web dev --host 0.0.0.0 --port 3001
```

In a second WSL shell:

```bash
cd apps/api
cargo run
```

Check from WSL and then from Windows:

```bash
curl http://127.0.0.1:3001/api/health
curl http://127.0.0.1:3000/api/health
ss -ltn | grep -E ':(3000|3001|1543[34])\\b'
```

```powershell
Invoke-WebRequest http://127.0.0.1:3001/api/health
```

If WSL curl passes but the Windows browser fails, inspect WSL port exposure,
Windows firewall, hostname resolution, and port ownership. Do not conclude that
container `127.0.0.1` is the WSL host.

## Linux native

Use the same Bash workflow as WSL without the Windows browser forwarding step:

```bash
cp env-example/.env.web.development.example apps/web/.env
cp env-example/.env.api.development.example apps/api/.env
pnpm install
pnpm --filter web dev
(cd apps/api && cargo run)
```

Use a local PostgreSQL, local Podman PostgreSQL publication, or the loopback
SSH tunnel. Keep `APP_ENV=development` and `local-development` client-IP mode
for private native development.

## Local Podman development

Copy the deployment example and prepare the active Web/API env files:

```bash
cp env-example/.env.deployment.development.example .env.deployment.development
cp env-example/.env.web.development.example apps/web/.env
cp env-example/.env.api.development.example apps/api/.env
```

Set the two PostgreSQL passwords in `.env.deployment.development`. Compose uses
those values both for the PostgreSQL services and for the container connection
URLs; it overrides `DATABASE_URL` and `NUXT_WEB_DB_URL` from the service env
files. Fill in the remaining local application secrets in `apps/api/.env` and
`apps/web/.env`. Render before starting:

```bash
podman compose --env-file .env.deployment.development \
  -p atlas-auth-development \
  -f compose.development.yaml config
```

The PostgreSQL services mount generated, schema-only snapshots from
`schemas/api/schema.sql` and `schemas/web/schema.sql`. PostgreSQL executes the
matching `/docker-entrypoint-initdb.d/` file only when that service's data
directory is empty. The API and Web containers then run their canonical
migrations before starting, establishing migration history and applying any
future forward migrations to an existing development volume.

Regenerate or validate the snapshots only with isolated disposable resources:

```bash
scripts/database-schema-bootstrap generate
scripts/database-schema-bootstrap validate-static
scripts/database-schema-bootstrap validate-fresh
scripts/database-schema-bootstrap check-drift
```

Start the isolated stack:

```bash
podman compose --env-file .env.deployment.development \
  -p atlas-auth-development \
  -f compose.development.yaml up --build
```

On the first clean start, both empty databases load their schema snapshots,
the API/Web migration runners record current migration history, and the
services start without a seed user or other application data. Create the first
development account through the normal registration flow.

The stack uses `web`, `api`, `auth-postgres-dev`, and `web-postgres-dev` on a
dedicated network. Web uses `api:3000`; API uses
`auth-postgres-dev:5432`; Web’s server-only database uses
`web-postgres-dev:5432`. The host-facing Web port is `3101`, API debugging is
`3100`, and PostgreSQL tooling ports are `15433` and `15434` by default.

Inspect the actual network after creation:

```bash
podman network ls
podman network inspect atlas-auth-development-network
podman ps --format '{{.Names}}\\t{{.Status}}\\t{{.Ports}}'
```

On Windows, first run `podman machine list`, `podman system connection list`,
and `podman info` in PowerShell. On WSL, verify that the selected WSL client is
connected to the intended Podman machine. See
[`environments.md`](environments.md) for the host/WSL/container distinction.

Stop only this development project:

```bash
podman compose --env-file .env.deployment.development \
  -p atlas-auth-development \
  -f compose.development.yaml down
```

Do not use `down --volumes` for this reset: it also removes development cache
volumes. Never run an unscoped `down`, prune, or volume removal command.

To reset only the two development databases, stop this project, verify that
`DEV_AUTH_POSTGRES_VOLUME` and `DEV_WEB_POSTGRES_VOLUME` resolve to the
development-only names in `.env.deployment.development`, remove exactly those
two volumes, and start the same project again. With the default example values,
the final removal command is explicitly scoped to these two names:

```bash
podman volume inspect \
  atlas-auth-development-auth-postgres-data \
  atlas-auth-development-web-postgres-data
podman volume rm \
  atlas-auth-development-auth-postgres-data \
  atlas-auth-development-web-postgres-data
```

If the copied deployment file uses custom names, substitute those exact names
only after inspecting them and confirming they are development-only. Do not
remove cache volumes and do not use a global Podman prune. A normal restart or
`up` against an existing volume does not rerun the PostgreSQL entrypoint
snapshots.

## Hot development and final images

The development Compose file mounts source and uses a Nuxt dev server/HMR.
Rust runs `cargo run`; restart the API after Rust edits unless a separately
installed reload strategy has been intentionally added. Cargo and pnpm caches
are development-only named volumes.

The existing `Containerfile.web` and `Containerfile.api` remain production
artifact definitions. Validate final images in a separate development project
with non-production environment files; do not replace a running production
image or attach a validation container to a production network.

## Environment validator

After copying and editing the files, run the read-only validator:

```bash
node scripts/validate-development-env --mode windows-native \
  --web-env apps/web/.env --api-env apps/api/.env
```

For containers:

```bash
node scripts/validate-development-env --mode local-container
```

The validator reports statuses only. It does not write files, create secrets,
start services, create databases, or modify production configuration.
