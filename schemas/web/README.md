# Web schema snapshot

`schema.sql` is a generated PostgreSQL 19 schema-only snapshot derived from
[`apps/web/server/db/migrations/`](../../apps/web/server/db/migrations/). Both
API and Web require PostgreSQL 19. Do not edit schema or fingerprint metadata
manually or infer PostgreSQL 16 compatibility from the former artifact.

Use the private isolated canonical/snapshot pair contract documented in the
[API snapshot guide](../api/README.md). Global generation and acceptance run:

```bash
scripts/database-schema-bootstrap generate --native --all --dump-container postgre
scripts/database-schema-bootstrap validate-static
```

For Web only, select `--web`. The existing `postgre` client mode must be
explicitly authorized; omit it when matching native `pg_dump` 19 is available.
The tool uses the actual existing Web migration runner through pnpm `12.25.1`.
It creates no resources and installs no dependencies.
Reset only task-owned targets to empty before `validate-fresh` or `check-drift`.

The Web database has exactly three tables: `app_user_profiles`,
`user_preferences` and `web_schema_migrations`. All three are empty in the
snapshot. The canonical runner records exactly six migration versions, `000`
through `005`, while both application tables remain empty. No API/Auth object
belongs in this database.

Generation validates a candidate, restores it independently and compares full
normalized schema output before replacement. Headers record actual PostgreSQL 19
source/client provenance and the portable repository-relative fingerprint format.
This corrects checkout-dependent metadata through reproducible generation,
without silently accepting a header mismatch or hand-editing the artifact.

The existing development service loads this snapshot only for an empty data
directory. Existing volumes use the Web migration runner; the snapshot is not a
second migration history. Container reconfiguration or recreation is a separate
operation and is never performed by schema tooling.
