import { callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, requireOrigin, sendBffError } from '~/server/utils/errors'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isLogoutOthersResponse } from '~/server/utils/auth-validators'

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const session = await requireSession(event)

  try {
    await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/sessions/logout-others', {
        method: 'POST',
        token,
        validate: isLogoutOthersResponse,
      }),
    )
    return { status: 'ok' }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
