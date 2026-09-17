# API/Auth schema snapshot

`apps/api/migrations/*.up.sql` are the authoritative API/Auth schema
definition. The SQLx migration runner embeds those migration files and owns
the forward schema history in `_sqlx_migrations`.

`schema.sql` is generated PostgreSQL 16 final-state evidence only. It is a
schema-only snapshot derived from the canonical migration output; do not edit
it manually and do not treat it as a migration baseline. Regenerate and check
it with:

```bash
scripts/database-schema-bootstrap generate
scripts/database-schema-bootstrap validate-static
```

## Separate bootstrap and validation paths

The canonical API bootstrap path is:

```text
empty PostgreSQL database
  → embedded SQLx runner
  → all 19 API migrations
  → AuthServer
```

Normal clean API startup uses this path. The development API container starts
with an empty API volume and runs `cargo run --bin api-db-migrate` before the
AuthServer process. The production image contains a separate, explicitly
authorized one-shot `api-db-migrate-production` executable; it must complete
successfully before a new AuthServer instance is started.

The snapshot-only path is separate validation evidence. The bootstrap tooling
can load `schema.sql` into a disposable empty database to inspect the final
object state, while another disposable empty database receives the canonical
SQLx migration chain. The tooling compares those two results for drift.

Never load the final API snapshot and then replay the API migrations. That
would mix two separate bootstrap paths and is not a supported startup or
deployment procedure. The snapshot does not replace migration history, and
the canonical runner does not use `schemas/api/schema.sql`.

The snapshot contains the complete empty API/Auth structure, including
`pgcrypto` and the structural SQLx `_sqlx_migrations` table. It contains no
application rows and no successful migration-history rows. After the
canonical runner completes, the API database has 15 application tables plus
`_sqlx_migrations` and exactly 19 successful migration rows.
