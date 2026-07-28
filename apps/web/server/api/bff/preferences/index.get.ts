import { requireSession } from '~/server/utils/authserver'
import { ensurePreferences } from '~/server/utils/web-db'
import { BffErrorCode, sendBffError } from '~/server/utils/errors'

export default defineEventHandler(async (event) => {
  const session = await requireSession(event)

  try {
    const preferences = await ensurePreferences(session.id)

    return {
      preferences: {
        id: preferences.id,
        theme: preferences.theme,
        locale: preferences.locale,
        timezone: preferences.timezone,
        email_notifications: preferences.email_notifications,
        created_at: preferences.created_at,
        updated_at: preferences.updated_at,
      },
    }
  } catch {
    return sendBffError(event, BffErrorCode.WEB_DB_ERROR, 503)
  }
})
