# API/Auth schema snapshot

`apps/api/migrations/*.up.sql` are the authoritative API/Auth definitions. The
native SQLx migrator embeds those bytes and records the forward chain in
`_sqlx_migrations`. `schema.sql` is generated PostgreSQL 19 schema-only
final-state evidence, not a migration baseline. Do not edit its schema,
fingerprint or migration metadata manually.

PostgreSQL 19 is the required repository baseline for both API and Web. A
PostgreSQL 18 dump client cannot dump the existing PostgreSQL 19 server. No
PostgreSQL 16 compatibility or downgrade is implied by the current contract.

## Reproducible native workflows

Precreate two empty task-owned databases for each selected schema. Supply the
following values through a private process environment without reading a shared
`.env` file or printing credentials:

- `SCHEMA_NATIVE_AUTHORIZED=true`
- Loopback `PGHOST` (`127.0.0.1` or `::1`), `PGPORT`, migration `PGUSER` and private
  `PGPASSWORD`
- Optional `SCHEMA_NATIVE_OWNER_ROLE=aa_rbac_<nonce>_owner`, an approved NOLOGIN
  owner available through controlled same-connection role selection
- `SCHEMA_NATIVE_API_DATABASE=aa_rbac_<nonce>_api_canonical`
- `SCHEMA_NATIVE_API_SNAPSHOT_DATABASE=aa_rbac_<nonce>_api_snapshot`
- `SCHEMA_NATIVE_WEB_DATABASE=aa_rbac_<nonce>_web_canonical`
- `SCHEMA_NATIVE_WEB_SNAPSHOT_DATABASE=aa_rbac_<nonce>_web_snapshot`

All selected names must be distinct and begin with `aa_rbac_`. API-only aliases
`SCHEMA_NATIVE_DATABASE` and `SCHEMA_NATIVE_SNAPSHOT_DATABASE` remain supported.
An inherited `PGDATABASE` must be absent or match one selected target. Alternate
libpq services, host-address overrides, password files and caller `PGOPTIONS`
are rejected. The helper creates no database, role, network or container.

With matching host `pg_dump` 19, omit `--dump-container`. When explicitly
authorized to borrow the matching client from the existing `postgre` server:

```bash
scripts/database-schema-bootstrap generate --native --api --dump-container postgre
scripts/database-schema-bootstrap validate-static --api
```

Reset only those task-owned target pairs to empty before each independent
runtime check, then run:

```bash
scripts/database-schema-bootstrap validate-fresh --native --api --dump-container postgre
scripts/database-schema-bootstrap check-drift --native --api --dump-container postgre
```

Without a scope, plain `generate`, `validate-fresh` and `check-drift` run both
schemas using the same explicit native resource contract. `--api` or `--web`
selects one schema. Historical `generate --native` remains API-only; specify
`--all` for global generation. Static validation also supports `--api`/`--web`.
Missing resources produce a precondition error without container fallback.

The helper checks every selected database's identity, version, owner selection
and emptiness before mutation. It uses the actual native API migrator and pnpm
`12.25.1` for the existing Web migration runner. No dependency installation
is performed. Controlled role options are supplied on each
connection; a separate `psql SET ROLE` never configures the Cargo/Web process.

The optional existing-container mode uses explicit local socket/port arguments,
truly unsets service/routing overrides, and compares native/container published
endpoint, database name, OID and server version. Only read-only identity queries
and schema dumps run there. Native execution remains the default; no container
is created, started, reconfigured or selected automatically.

## Evidence and publication gates

Both snapshot headers record PostgreSQL 19 source/tool provenance and
`repository-relative-sha256-v1`. The fingerprint hashes sorted repository-relative
migration paths and contents, so moving an unchanged checkout does not invalidate
it. The previous absolute-path hash was not reproducible between checkouts.
Regeneration must establish canonical/schema equivalence before new metadata is
published; changing a header alone is not valid drift repair.

Generation applies canonical migrations to one empty database, creates a
validated candidate, restores it into the independent empty snapshot database,
and compares complete normalized schema dumps. Every selected artifact must pass
before any existing snapshot is replaced. No structural SQL or PostgreSQL 19
session setting is removed for an older server. Existing noise normalization
removes only dump restrict tokens, owner-comment noise and trailing blank lines.

Checks retain generated markers, fingerprints, migration versions, table/index
inventories, catalog constraints, zero application rows and migration-history
rules. Query, migration, restore and dump processes have explicit time bounds;
raw credential-bearing diagnostics are suppressed before collection. Private
schema/catalog temporary files are removed at exit. The operator owns target
creation/reset/cleanup and any separately authorized native HTTP health checks.

The API migration source chain contains 29 migrations and defines 22 public
tables: 21 application tables plus `_sqlx_migrations`, with `pgcrypto` and 29
foreign keys. The regenerated PostgreSQL 19 snapshot records all 29 source
migration versions through `20261211000001`. Do not edit its DDL or metadata
manually.

Snapshot-only state has no application or migration-history rows. A canonical
database migrated from an empty isolated validation target must have 29
successful migration rows and zero application rows. Never restore the final API
snapshot and then replay the canonical API chain; those are independent bootstrap paths.
Normal AuthServer startup uses the canonical migration release procedure.

Schema equivalence does not establish effective ACLs, runtime privileges,
authentication behavior or the owner/migrator/runtime/provisioner boundary.
Those require their separate actual-login and application checks.
