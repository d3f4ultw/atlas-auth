# Development PostgreSQL

Always establish this distinction before running migrations or destructive tests:

```text
production PostgreSQL  ≠  development/test PostgreSQL
```

The development stack has two PostgreSQL services:

| Service | Consumer | Default database/user | Host tooling port |
| --- | --- | --- | --- |
| `auth-postgres-dev` | API `DATABASE_URL` | `atlas_auth_dev` / `atlas_auth_dev` | `127.0.0.1:15433` |
| `web-postgres-dev` | Web `NUXT_WEB_DB_URL` | `atlas_web_dev` / `atlas_web_dev` | `127.0.0.1:15434` |

The service DNS names are used only inside the Compose network. The host ports
are loopback-only and are for tooling or native processes.

## Local PostgreSQL

Use native PostgreSQL or the two development containers for schema work,
migrations, resets, destructive tests, and automated tests. Prefer local
containers when the test must also prove private container networking.

Before a destructive operation, verify identity:

```bash
psql 'postgresql://<dev-user>:<dev-password>@127.0.0.1:<dev-port>/<dev-db>' \
  -c 'select current_database(), current_user, inet_server_addr(), inet_server_port();'
```

Do not print the full URL in a report or terminal capture. Use a development
role and development-only test data.

## Schema ownership

Both databases use canonical migrations as their schema authority. Generated
snapshots are final-schema artifacts for controlled bootstrap/inspection, not a
second migration history.

* API/Auth: `apps/api/migrations/*.up.sql`, executed in development by the
  embedded `cargo run --bin api-db-migrate` command.
* Web: `apps/web/server/db/migrations/*.up.sql`, executed by
  `pnpm --filter web db:migrate`.

`schemas/api/schema.sql` and `schemas/web/schema.sql` are generated PostgreSQL
16 schema-only snapshots. The API snapshot is not mounted by the development
Compose service; a clean API volume is initialized by the canonical API runner.
The Web snapshot remains mounted for the existing Web development bootstrap.
Neither snapshot is a second migration authority, and neither may be followed
by replaying the API migration chain. Regenerate them from disposable databases with
`scripts/database-schema-bootstrap generate`.

The API snapshot contains 15 application tables, `pgcrypto`, and the
structural SQLx `_sqlx_migrations` table. The current hand-authored
`apps/api/schema/` initializer was incomplete and has been retired.

## Production migration release step

Production PostgreSQL must be created empty. Before a new AuthServer instance
is allowed to serve traffic, run the one-shot migration executable packaged in
the production API image on the private deployment network:

```bash
podman run --rm \
  --network "$DEPLOYMENT_NETWORK" \
  --env-file "$DEPLOYMENT_API_ENV_FILE" \
  -e APP_ENV=production \
  -e API_MIGRATION_MODE=production \
  -e API_MIGRATION_AUTHORIZED=true \
  --entrypoint /app/api-db-migrate-production \
  "$DEPLOYMENT_API_IMAGE"
```

The command uses the exact embedded `apps/api/migrations/*.up.sql` bytes,
updates SQLx history normally, exits nonzero on failure, and exits after
completion. It does not read `schemas/api/schema.sql`. The `api` and `all`
targets of `scripts/deploy-atlas-auth` run this step after building the API
image and before recreating the AuthServer; a migration failure stops that
release before the new API service is started. A Web-only deployment does not
run an API migration.

All three production-intent variables are required by the executable. Missing
or mismatched intent fails closed before it attempts a database connection.
The normal `/app/api` entrypoint never runs migrations opportunistically.

The Web database contains exactly three tables:

* `app_user_profiles`;
* `user_preferences`;
* `web_schema_migrations`.

The first two are the only Web application tables. The third stores only
migration metadata after the runner executes. Web must never contain AuthServer
tables.

Web profile/preferences schema is owned by the Web migration runner:

```bash
pnpm --filter web db:migrate
```

Use `db:migrate:down` only against a disposable development/test Web database.
Production migrations remain a separately reviewed forward-only operation.

The Web snapshot is mounted at
`/docker-entrypoint-initdb.d/10-web-schema.sql`. PostgreSQL processes it only
for an empty Web data directory. The API snapshot is intentionally not mounted:
the API container runs `api-db-migrate` against an empty API volume before
starting. A normal restart does not recreate or reset either schema; existing
development volumes are upgraded by their canonical migration commands.

Before the Web runner runs, all three structures exist and all three tables
are empty. After it runs, `app_user_profiles` and `user_preferences` remain
empty and `web_schema_migrations` contains exactly the four expected metadata
versions (`000` through `003`). Migration metadata is not seed/application
data.

For a complete object and no-data check, run:

```bash
scripts/database-schema-bootstrap validate-fresh
scripts/database-schema-bootstrap check-drift
```

## Discover a VPS development database

Do not infer the target from a production container name. On the VPS, inspect
only the explicitly provisioned development stack:

```bash
podman ps --format '{{.Names}}\\t{{.Status}}\\t{{.Ports}}'
podman port <development-postgres-container>
podman inspect <development-postgres-container> \
  --format '{{range $name, $v := .NetworkSettings.Networks}}{{$name}} ip={{$v.IPAddress}} aliases={{$v.Aliases}}{{"\n"}}{{end}}'
```

Prefer a VPS loopback publication returned by `podman port`. Container IPs are
runtime-assigned and are not stable database destinations. Confirm the
database name, role, service identity, and volume before using it.

## SSH tunnel from Windows

Windows OpenSSH PowerShell command:

```powershell
ssh -N -T -o ExitOnForwardFailure=yes -o ServerAliveInterval=60 -L 127.0.0.1:15432:127.0.0.1:<development-vps-port> <vps-user>@<vps-host>
```

Keep the terminal open. Verify from another PowerShell window:

```powershell
Test-NetConnection 127.0.0.1 -Port 15432
pg_isready -h 127.0.0.1 -p 15432 -U <dev-user> -d <dev-api-db>
```

Set the native API `DATABASE_URL` to the local endpoint:

```text
postgresql://<dev-user>:<dev-password>@127.0.0.1:15432/<dev-api-db>
```

Use a second local port such as `15435` for a separate Web database tunnel.

## SSH tunnel from WSL/Linux

Bash command:

```bash
ssh -N -T \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=60 \
  -L 127.0.0.1:15432:127.0.0.1:<development-vps-port> \
  <vps-user>@<vps-host>
```

Verify from WSL/Linux:

```bash
ss -ltn | grep ':15432'
pg_isready -h 127.0.0.1 -p 15432 -U <dev-user> -d <dev-api-db>
```

The tunnel binds to the local loopback only. Stop the foreground tunnel with
`Ctrl-C`; if backgrounded, stop only the recorded SSH process.

## Container → host tunnel

This is an advanced path:

```text
api container → verified Podman host gateway → host SSH tunnel → VPS dev DB
```

Container `127.0.0.1` is the container itself. It does not mean the Windows,
WSL, or Linux host. Verify the actual host-access mechanism on the installed
Podman backend before using it. A candidate alias such as
`host.containers.internal` must prove both DNS resolution and TCP reachability;
it must not be hardcoded merely because it works on another machine.

The loopback-only SSH listener may still be unreachable from the container even
when the alias resolves. If a narrowly scoped route cannot be proven, use
`postgres-dev` or run the API natively. Never bind the tunnel to `0.0.0.0` as a
shortcut and never expose PostgreSQL publicly.

## Tunnel failures

Check SSH authentication, `ExitOnForwardFailure`, local port collision, VPS
`podman port`, development PostgreSQL readiness, database/user permissions, and
the selected database identity. A tunnel forwards TCP only; it does not fix
wrong credentials, database names, TLS settings, schema state, or wrong
production targets.
