/**
 * Web DB migration runner.
 *
 * Run outside Nuxt (via `tsx`) with a direct `pg.Pool` so we don't depend
 * on Nuxt runtime config or Nitro auto-imports. Production connection details
 * come from private `_FILE` mounts; direct values are accepted only in development
 *
 * Usage:
 *   pnpm --filter web db:migrate          # apply pending migrations
 *   pnpm --filter web db:migrate:down     # rollback the latest migration
 *
 * Conventions:
 *   - Migration files live in `server/db/migrations/` relative to
 *     `apps/web/`. They follow the pattern:
 *       NNN_description.{up,down}.sql
 *   - The `web_schema_migrations` table (created by `000_...up.sql`) tracks
 *     which versions have been applied.
 *   - Every migration runs inside its own transaction.
 *   - Already-applied migrations are skipped (idempotent).
 */

import { Pool } from 'pg'
import { readdirSync, readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { readRuntimeSecret } from '../utils/runtime-secret.mjs'

// ─── Configuration ─────────────────────────────────────────────────────────

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)
const MIGRATIONS_DIR = resolve(__dirname, '..', 'db', 'migrations')

// ─── Helpers ───────────────────────────────────────────────────────────────

interface Migration {
  version: string
  name: string
  upFile: string
  downFile: string
}

/**
 * Returns the list of local migration files, sorted by version prefix.
 */
function discoverMigrations(): Migration[] {
  const files = readdirSync(MIGRATIONS_DIR)
  const upFiles = files
    .filter((f) => f.endsWith('.up.sql'))
    .sort()

  const migrations: Migration[] = []
  for (const upFile of upFiles) {
    const base = upFile.replace('.up.sql', '')
    // Version is the numeric prefix (e.g. "001" from "001_create_app_user_profiles")
    const match = base.match(/^(\d+)_/)
    const version: string = match ? match[1]! : base
    const downFile = `${base}.down.sql`
    if (!files.includes(downFile)) {
      console.warn(`[migrate] Missing down file for migration "${base}" — skipping`)
      continue
    }
    migrations.push({
      version,
      name: base,
      upFile: resolve(MIGRATIONS_DIR, upFile),
      downFile: resolve(MIGRATIONS_DIR, downFile),
    })
  }
  return migrations
}

/**
 * Reads the file at `path` and returns it as a string.
 */
function readSql(path: string): string {
  return readFileSync(path, 'utf-8')
}

/**
 * Bootstraps the `web_schema_migrations` tracking table if it doesn't exist.
 * This is done before running any migrations so that migration 000 itself
 * can be tracked (even though it creates the table, this bootstrap makes
 * the runner idempotent on a fresh database where 000 hasn't run yet).
 */
async function bootstrapMigrationsTable(pool: Pool): Promise<void> {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS web_schema_migrations (
        version     TEXT        PRIMARY KEY,
        name        TEXT        NOT NULL,
        applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `)
}

/**
 * Returns the set of already-applied migration versions.
 */
async function getAppliedVersions(pool: Pool): Promise<Set<string>> {
  const result = await pool.query<{ version: string }>(
    `SELECT version FROM web_schema_migrations ORDER BY version ASC`
  )
  return new Set(result.rows.map((r) => r.version))
}

// ─── Commands ──────────────────────────────────────────────────────────────

/**
 * Applies all pending migrations in order.
 */
async function migrateUp(pool: Pool): Promise<void> {
  const migrations = discoverMigrations()
  if (migrations.length === 0) {
    console.log('[migrate:up] No migration files found.')
    return
  }

  const applied = await getAppliedVersions(pool)
  const pending = migrations.filter((m) => !applied.has(m.version))

  if (pending.length === 0) {
    console.log('[migrate:up] All migrations already applied. Nothing to do.')
    return
  }

  console.log(`[migrate:up] Found ${pending.length} pending migration(s).`)

  for (const migration of pending) {
    const sql = readSql(migration.upFile)
    console.log(`[migrate:up] Applying ${migration.name}...`)

    try {
      await pool.query('BEGIN')
      await pool.query(sql)
      await pool.query(
        `INSERT INTO web_schema_migrations (version, name) VALUES ($1, $2)`,
        [migration.version, migration.name]
      )
      await pool.query('COMMIT')
      console.log(`[migrate:up] ✓ ${migration.name} applied.`)
    } catch {
      await pool.query('ROLLBACK').catch(() => {})
      console.error(`[migrate:up] ✗ ${migration.name} failed.`)
      process.exit(1)
    }
  }

  console.log('[migrate:up] Done.')
}

/**
 * Rolls back the single most recently applied migration.
 *
 * Intended for local/manual dev cleanup only (per Phase 17 plan guardrail).
 * Production rollbacks should use a new forward migration.
 */
async function migrateDown(pool: Pool): Promise<void> {
  const applied = await getAppliedVersions(pool)

  if (applied.size === 0) {
    console.log('[migrate:down] No migrations applied. Nothing to rollback.')
    return
  }

  // Find the latest applied migration version.
  const appliedSorted = [...applied].sort()
  const latestVersion = appliedSorted[appliedSorted.length - 1]

  const migrations = discoverMigrations()
  const migration = migrations.find((m) => m.version === latestVersion)

  if (!migration) {
    console.error(
      `[migrate:down] Version "${latestVersion}" is applied but no local .down.sql found.`
    )
    process.exit(1)
  }

  const sql = readSql(migration.downFile)
  console.log(`[migrate:down] Rolling back ${migration.name}...`)

  try {
    await pool.query('BEGIN')
    await pool.query(sql)
    await pool.query(
      `DELETE FROM web_schema_migrations WHERE version = $1`,
      [migration.version]
    )
    await pool.query('COMMIT')
    console.log(`[migrate:down] ✓ ${migration.name} rolled back.`)
  } catch {
    await pool.query('ROLLBACK').catch(() => {})
    console.error(`[migrate:down] ✗ ${migration.name} rollback failed.`)
    process.exit(1)
  }
}

// ─── Entry point ───────────────────────────────────────────────────────────

async function main(): Promise<void> {
  let connectionString: string | undefined
  try {
    connectionString = readRuntimeSecret('NUXT_WEB_DB_URL')
      ?? readRuntimeSecret('WEB_DATABASE_URL')
  } catch {
    console.error('[migrate] Invalid database credential configuration.')
    process.exit(1)
  }

  if (!connectionString) {
    console.error('[migrate] Database credentials are not configured.')
    process.exit(1)
  }

  const pool = new Pool({ connectionString, max: 2 })
  pool.on('error', () => {
    console.error('[migrate] Database connection failed.')
  })

  try {
    // Bootstrap the tracking table first so migration 000 can be tracked.
    await bootstrapMigrationsTable(pool)

    const command = process.argv[2]
    if (command === 'down') {
      await migrateDown(pool)
    } else {
      await migrateUp(pool)
    }
  } finally {
    await pool.end()
  }
}

main().catch(() => {
  console.error('[migrate] Database migration failed.')
  process.exit(1)
})
