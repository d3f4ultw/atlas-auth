import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { clearBffSession, createBffSession, requireSession, type AuthSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { isTokenResponse } from '~/server/utils/auth-validators'

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  let session: AuthSession | undefined
  try {
    session = await requireSession(event)
  } catch {
    return { authenticated: false }
  }

  try {
    const response = await callAuthServer(event, '/auth/refresh', {
      validate: isTokenResponse,
      method: 'POST',
      body: { refresh_token: session.refreshToken },
    })

    const tokens = {
      accessToken: response.access_token,
      refreshToken: response.refresh_token,
    }

    await createBffSession(event, { id: session.id, email: session.email, name: session.name }, tokens)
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
