import { callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, sendBffError } from '~/server/utils/errors'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isTwoFactorStatus } from '~/server/utils/auth-validators'

export default defineEventHandler(async (event) => {
  const session = await requireSession(event)

  try {
    const status = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/status', { token, validate: isTwoFactorStatus }),
    )
    return status
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
