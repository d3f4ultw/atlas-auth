import { AuthErrorCode } from '~/server/utils/auth-client'
import { clearBffSession, requireSession, type AuthSession } from '~/server/utils/authserver'
import { finalizeBffSession } from '~/server/utils/bff-session-finalization'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { coordinateRefresh } from '~/server/utils/refresh-coordinator'

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  let session: AuthSession | undefined
  try {
    session = await requireSession(event)
  } catch {
    return { authenticated: false }
  }

  try {
    const tokens = await coordinateRefresh(event, session)

    await finalizeBffSession(event, { id: session.id, email: session.email, name: session.name }, tokens, {
      operation: 'refresh',
      compensation: 'none',
    })
    return { status: 'ok' }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    if (statusMessage === AuthErrorCode.RATE_LIMITED) {
      return sendBffError(event, BffErrorCode.RATE_LIMITED, 429)
    }

    if (statusMessage === AuthErrorCode.NETWORK_ERROR) {
      return sendBffError(event, BffErrorCode.NETWORK_ERROR, 503)
    }

    if (
      statusMessage === AuthErrorCode.REFRESH_TOKEN_EXPIRED
      || statusMessage === AuthErrorCode.REFRESH_REUSE_DETECTED
      || statusMessage === AuthErrorCode.SESSION_REVOKED
    ) {
      clearBffSession(event)
      return sendBffError(event, BffErrorCode.SESSION_REVOKED, 401)
    }

    const mapped = mapAuthErrorToBff(statusMessage as AuthErrorCode)
    return sendBffError(event, mapped.bffCode, mapped.status)
  }
})
