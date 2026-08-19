import { requireLiveSession } from '~/server/utils/require-live-session'
import { ensureProfile } from '~/server/utils/web-db'
import { BffErrorCode, sendBffError } from '~/server/utils/errors'

export default defineEventHandler(async (event) => {
  const session = await requireLiveSession(event)

  try {
    const profile = await ensureProfile(session.id, session.name)

    return {
      profile: {
        id: profile.id,
        display_name: profile.display_name,
        bio: profile.bio,
        avatar_url: profile.avatar_url,
        onboarding_completed: profile.onboarding_completed,
        created_at: profile.created_at,
        updated_at: profile.updated_at,
      },
    }
  } catch {
    return sendBffError(event, BffErrorCode.WEB_DB_ERROR, 503)
  }
})
