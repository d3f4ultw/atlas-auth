import { requireLiveSession } from '~/server/utils/require-live-session'
import { ensureProfile, query, type AppProfile } from '~/server/utils/web-db'
import { BffErrorCode, requireOrigin, sendBffError } from '~/server/utils/errors'
import { displayAuthIdentity } from '~/utils/auth-identity'

const DISPLAY_NAME_MAX = 100
const BIO_MAX = 500

interface ProfilePatchBody {
  display_name?: unknown
  bio?: unknown
  onboarding_completed?: unknown
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function isBoolean(value: unknown): value is boolean {
  return typeof value === 'boolean'
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const session = await requireLiveSession(event)

  const raw = await readBody<ProfilePatchBody>(event)

  // Reject null/undefined body or non-objects.
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  const allowedKeys = new Set(['display_name', 'bio', 'onboarding_completed'])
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

  if (providedKeys.includes('display_name')) {
    const value = raw.display_name
    if (!isNullableString(value)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    if (typeof value === 'string' && value.length > DISPLAY_NAME_MAX) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    params.push(value)
    sets.push(`display_name = $${params.length}`)
  }

  if (providedKeys.includes('bio')) {
    const value = raw.bio
    if (!isNullableString(value)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    if (typeof value === 'string' && value.length > BIO_MAX) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    params.push(value)
    sets.push(`bio = $${params.length}`)
  }

  if (providedKeys.includes('onboarding_completed')) {
    const value = raw.onboarding_completed
    if (!isBoolean(value)) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    params.push(value)
    sets.push(`onboarding_completed = $${params.length}`)
  }

  sets.push('updated_at = NOW()')

  params.push(session.id)

  try {
    const updated = await query<AppProfile>(
      `UPDATE app_user_profiles
       SET ${sets.join(', ')}
       WHERE auth_user_id = $${params.length}
       RETURNING *`,
      params,
    )

    if (updated.rows.length === 0) {
      await ensureProfile(session.id, displayAuthIdentity(session))
      const retried = await query<AppProfile>(
        `UPDATE app_user_profiles
         SET ${sets.join(', ')}
         WHERE auth_user_id = $${params.length}
         RETURNING *`,
        params,
      )
      return { profile: stripAuthUserId(retried.rows[0]!) }
    }

    return { profile: stripAuthUserId(updated.rows[0]!) }
  } catch {
    return sendBffError(event, BffErrorCode.WEB_DB_ERROR, 503)
  }
})

function stripAuthUserId(row: AppProfile) {
  return {
    id: row.id,
    display_name: row.display_name,
    bio: row.bio,
    avatar_url: row.avatar_url,
    onboarding_completed: row.onboarding_completed,
    created_at: row.created_at,
    updated_at: row.updated_at,
  }
}
