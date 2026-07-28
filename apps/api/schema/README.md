# AuthServer PostgreSQL Schema

This directory contains an ordered set of idempotent SQL files that
initialize an empty PostgreSQL database to the exact structure expected
by the AuthServer (Rust/Axum/SQLx) backend.

## Prerequisites

- PostgreSQL **15+** with a database already created (the init script
  does **not** run `CREATE DATABASE` or `CREATE ROLE`).
- The `DATABASE_URL` must point to an empty database reachable from the
  host running the script.
- The `psql` client must be installed and available on `PATH`.

## Quick start

```bash
# Using a positional argument:
./init.sh "postgres://user:pass@localhost:5432/authserver"

# Using an environment variable:
DATABASE_URL="postgres://user:pass@localhost:5432/authserver" ./init.sh
```

## What it does

`init.sh` applies every `0*.sql` file in glob order via `psql` with
`ON_ERROR_STOP=1 --single-transaction` per file. The files are:

| File | Contents |
|------|----------|
| `00_extensions.sql` | Creates the `pgcrypto` extension (`gen_random_uuid()`) |
| `01_core_auth.sql` | `users`, `sessions`, `refresh_tokens`, `oauth_accounts`, `security_events` |
| `02_password_reset.sql` | `password_reset_tokens` |
| `03_oauth.sql` | `oauth_states` |
| `04_two_factor.sql` | `recovery_codes`, `auth_challenges`, `two_factor_pending` |

Tables are created in an order that resolves all foreign-key
dependencies. Every statement uses `IF NOT EXISTS` / `IF EXISTS`, so
the script is **idempotent** — safe to re-run against an already-
initialized database.

## Compatibility with `sqlx migrate run`

If the team later runs `sqlx migrate run`, the migrations under
`apps/api/migrations/` are also `IF NOT EXISTS` and will converge
to the same schema. The only difference is that `sqlx` records rows
in its own `_sqlx_migrations` tracking table — the DDL itself is
identical. You can safely run either workflow; the end state is the
same.
