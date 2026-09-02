# Web schema snapshot

`schema.sql` is a generated PostgreSQL 16 schema-only snapshot. It is derived
from the canonical Web migrations in
[`apps/web/server/db/migrations/`](../../apps/web/server/db/migrations/); do not
edit it manually.

Regenerate and validate it with:

```bash
scripts/database-schema-bootstrap generate
scripts/database-schema-bootstrap validate-static
```

The Web database contains exactly three tables: the two application tables
`app_user_profiles` and `user_preferences`, plus the migration metadata table
`web_schema_migrations`. All three structures exist in the snapshot, and all
three are empty there. The Web startup command runs the existing
`pnpm --filter web db:migrate` runner afterward, which records only migration
metadata rows and applies future forward migrations.

The matching development PostgreSQL service is `web-postgres-dev`. PostgreSQL
loads this file through `/docker-entrypoint-initdb.d/` only when its data
directory is empty. Existing development volumes are upgraded by the Web
migration runner, not by rerunning this snapshot. No API/Auth table belongs in
this database.
