import { requireLiveSession } from '~/server/utils/require-live-session'
import { ensurePreferences, query, type UserPreferences } from '~/server/utils/web-db'
import { BffErrorCode, requireOrigin, sendBffError } from '~/server/utils/errors'
import { isValidIanaTimezone } from '~/utils/timezone'

const ALLOWED_THEMES = new Set(['system', 'light', 'dark'])
const ALLOWED_LOCALES = new Set(['en', 'es'])
const LOCALE_MAX = 10
const TIMEZONE_MAX = 50
const TIMEZONE_AUTO = 'auto'

interface PreferencesPatchBody {
  theme?: unknown
  locale?: unknown
  timezone?: unknown
  email_notifications?: unknown
}

function isBoolean(value: unknown): value is boolean {
  return typeof value === 'boolean'
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const session = await requireLiveSession(event)

  const raw = await readBody<PreferencesPatchBody>(event)

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  const allowedKeys = new Set(['theme', 'locale', 'timezone', 'email_notifications'])
  const providedKeys = Object.keys(raw)

  for (const key of providedKeys) {
    if (!allowedKeys.has(key)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
  }

  if (providedKeys.length === 0) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  const sets: string[] = []
  const params: unknown[] = []

  if (providedKeys.includes('theme')) {
    const value = raw.theme
    if (typeof value !== 'string' || !ALLOWED_THEMES.has(value)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    params.push(value)
    sets.push(`theme = $${params.length}`)
  }

  if (providedKeys.includes('locale')) {
    const value = raw.locale
    if (typeof value !== 'string' || !ALLOWED_LOCALES.has(value)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    if (value.length > LOCALE_MAX) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    params.push(value)
    sets.push(`locale = $${params.length}`)
  }

  if (providedKeys.includes('timezone')) {
    const value = raw.timezone
    if (typeof value !== 'string') {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    if (value.length > TIMEZONE_MAX) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    if (value !== TIMEZONE_AUTO && !isValidIanaTimezone(value)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    params.push(value)
    sets.push(`timezone = $${params.length}`)
  }

  if (providedKeys.includes('email_notifications')) {
    const value = raw.email_notifications
    if (!isBoolean(value)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    params.push(value)
    sets.push(`email_notifications = $${params.length}`)
  }

  sets.push('updated_at = NOW()')

  params.push(session.id)

  try {
    const updated = await query<UserPreferences>(
      `UPDATE user_preferences
       SET ${sets.join(', ')}
       WHERE auth_user_id = $${params.length}
       RETURNING *`,
      params,
    )

    if (updated.rows.length === 0) {
      await ensurePreferences(session.id)
      const retried = await query<UserPreferences>(
        `UPDATE user_preferences
         SET ${sets.join(', ')}
         WHERE auth_user_id = $${params.length}
         RETURNING *`,
        params,
      )
      return { preferences: stripAuthUserId(retried.rows[0]!) }
    }

    return { preferences: stripAuthUserId(updated.rows[0]!) }
  } catch {
    return sendBffError(event, BffErrorCode.WEB_DB_ERROR, 503)
  }
})

function stripAuthUserId(row: UserPreferences) {
  return {
    id: row.id,
    theme: row.theme,
    locale: row.locale,
    timezone: row.timezone,
    email_notifications: row.email_notifications,
    created_at: row.created_at,
    updated_at: row.updated_at,
  }
}
