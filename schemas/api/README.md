# API/Auth schema snapshot

`schema.sql` is a generated PostgreSQL 16 schema-only snapshot. It is derived
from the canonical SQLx migrations in
[`apps/api/migrations/`](../../apps/api/migrations/); do not edit it manually.

Regenerate and validate it with:

```bash
scripts/database-schema-bootstrap generate
scripts/database-schema-bootstrap validate-static
```

The snapshot contains the complete empty API/Auth structure, including
`pgcrypto` and the structural SQLx `_sqlx_migrations` table. It contains no
application rows and no SQLx migration-history rows. The development API
startup command runs the canonical SQLx migrator after this snapshot has been
loaded, establishing migration history and applying future forward migrations.

The matching development PostgreSQL service is `auth-postgres-dev`. PostgreSQL
loads this file through `/docker-entrypoint-initdb.d/` only when its data
directory is empty. Existing development volumes are upgraded by migrations,
not by rerunning this snapshot.
