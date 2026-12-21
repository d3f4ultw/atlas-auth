/**
 * Web DB — server-only PostgreSQL client.
 *
 * Exposes a singleton `pg.Pool` keyed on a private runtime secret file. This
 * module is NEVER bundled for the browser — Nitro tree-shakes `server/` code
 * from the client bundle
 *
 * Import conventions:
 *   import { getWebDb, query, ensureProfile, ensurePreferences } from '~~/server/utils/web-db'
 *   import type { AppProfile, UserPreferences } from '~~/server/utils/web-db'
 */

import { Pool, type QueryResult, type QueryResultRow } from 'pg'
import { BffErrorCode } from '~/server/utils/errors'
import { readRuntimeSecret } from './runtime-secret.mjs'

// ─── Types (match the migration DDL exactly) ───────────────────────────────

export interface AppProfile {
  id: string // UUID
  auth_user_id: string // UUID — matches AuthServer user.id
  display_name: string | null
  avatar_url: string | null
  bio: string | null
  onboarding_completed: boolean
  created_at: string // ISO 8601 TIMESTAMPTZ
  updated_at: string // ISO 8601 TIMESTAMPTZ
}

export interface UserPreferences {
  id: string // UUID
  auth_user_id: string // UUID — matches AuthServer user.id
  theme: string
  locale: string
  timezone: string
  email_notifications: boolean
  created_at: string // ISO 8601 TIMESTAMPTZ
  updated_at: string // ISO 8601 TIMESTAMPTZ
}

// ─── Singleton pool ────────────────────────────────────────────────────────

let _pool: Pool | null = null

/**
 * Returns the shared `pg.Pool` for the web database.
 *
 * The connection string is read when the server needs its database pool,
 * never while Nuxt builds the application
 *
 * Throws a 503-level error if the private database URL is unavailable
 */
export function getWebDb(): Pool {
  if (_pool) {
    return _pool
  }

  let connectionString: string | undefined
  try {
    connectionString = readRuntimeSecret('NUXT_WEB_DB_URL')
      ?? readRuntimeSecret('WEB_DATABASE_URL')
  } catch {
    throw createError({
      statusCode: 503,
      statusMessage: BffErrorCode.WEB_DB_ERROR,
    })
  }

  if (!connectionString) {
    throw createError({
      statusCode: 503,
      statusMessage: BffErrorCode.WEB_DB_ERROR,
    })
  }

  _pool = new Pool({ connectionString, max: 10, connectionTimeoutMillis: 5000 })
  _pool.on('error', () => {
    console.error('[web-db] pool error')
  })
  return _pool
}

// ─── Convenience query helper ──────────────────────────────────────────────

/**
 * Runs a parameterized SQL query against the web database pool.
 *
 * Prefer this over `getWebDb().query(...)` for the extra logging and
 * consistent error shape. In production you may want to attach structured
 * spans here.
 */
export async function query<T extends QueryResultRow = QueryResultRow>(
  text: string,
  params?: unknown[],
): Promise<QueryResult<T>> {
  const pool = getWebDb()
  try {
    return await pool.query<T>(text, params)
  } catch {
    console.error('[web-db] query failed')
    throw createError({
      statusCode: 503,
      statusMessage: BffErrorCode.WEB_DB_ERROR,
    })
  }
}

// ─── Profile helpers ───────────────────────────────────────────────────────

/**
 * Ensures an `app_user_profiles` row exists for the given AuthServer user.
 *
 * - If a profile already exists, returns it unchanged.
 * - If no profile exists, INSERTs a new row with sensible defaults and
 *   returns it.
 *
 * Callers MUST validate `authUserId` is a real UUID from `requireSession()`
 * before calling this helper.
 */
export async function ensureProfile(
  authUserId: string,
  displayName?: string | null,
): Promise<AppProfile> {
  // Insert first so concurrent authenticated requests cannot race between a
  // SELECT and INSERT. An existing row is never changed by profile ensure.
  const created = await query<AppProfile>(
    `INSERT INTO app_user_profiles (auth_user_id, display_name)
     VALUES ($1, $2)
     ON CONFLICT (auth_user_id) DO NOTHING
     RETURNING *`,
    [authUserId, displayName ?? null],
  )

  if (created.rows.length > 0) {
    return created.rows[0]!
  }

  const existing = await query<AppProfile>(
    `SELECT * FROM app_user_profiles WHERE auth_user_id = $1`,
    [authUserId],
  )

  return existing.rows[0]!
}

// ─── Preferences helpers ───────────────────────────────────────────────────

/**
 * Ensures a `user_preferences` row exists for the given AuthServer user.
 *
 * - If preferences already exist, returns them unchanged.
 * - If no preferences exist, INSERTs a new row with system defaults and
 *   returns it.
 *
 * Callers MUST validate `authUserId` is a real UUID from `requireSession()`
 * before calling this helper.
 */
export async function ensurePreferences(
  authUserId: string,
): Promise<UserPreferences> {
  // Insert first so concurrent first access is serialized by the unique key.
  const created = await query<UserPreferences>(
    `INSERT INTO user_preferences (auth_user_id, theme, timezone)
     VALUES ($1, $2, $3)
     ON CONFLICT (auth_user_id) DO NOTHING
     RETURNING *`,
    [authUserId, 'system', 'auto'],
  )

  if (created.rows.length > 0) {
    return created.rows[0]!
  }

  // Read the winning row in a separate statement with a fresh snapshot.
  const existing = await query<UserPreferences>(
    `SELECT * FROM user_preferences WHERE auth_user_id = $1`,
    [authUserId],
  )

  const preferences = existing.rows[0]
  if (!preferences) {
    throw createError({
      statusCode: 503,
      statusMessage: BffErrorCode.WEB_DB_ERROR,
    })
  }

  return preferences
}
