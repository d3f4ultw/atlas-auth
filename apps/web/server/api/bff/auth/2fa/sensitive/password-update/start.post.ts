import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession, type AuthSession } from '~/server/utils/authserver'
import {
  BffErrorCode,
  getH3ErrorMessage,
  mapAuthErrorToBff,
  requireOrigin,
  sendBffError,
} from '~/server/utils/errors'
import {
  clearPasswordUpdateAccessCookie,
  setPasswordUpdateAccessCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { isSensitiveReauthStartResponse } from '~/server/utils/auth-validators'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

function isMissingSessionError(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false
  const error = value as Record<string, unknown>
  return error.statusCode === 401 && error.statusMessage === 'Unauthorized'
}

/**
 * Starts only the fixed password-update factor challenge. The action is not
 * accepted from browser input and the challenge ID is kept in an HttpOnly
 * cookie.
 */
export default defineEventHandler(async (event) => {
  requireOrigin(event)
  let session: AuthSession
  try {
    session = await requireSession(event)
  } catch (error) {
    clearPasswordUpdateAccessCookie(event)
    if (isMissingSessionError(error)) {
      return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
    }
    throw error
  }

  // A new start replaces any stale pointer. AuthServer invalidates the old
  // server row for the same user/session/action atomically before insertion.
  clearPasswordUpdateAccessCookie(event)

  try {
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/password-update/start', {
        method: 'POST',
        token,
        validate: isSensitiveReauthStartResponse,
      }),
    )

    const challengeId = data.challenge_id
    if (data.step !== 'factor' || !challengeId) {
      return sendBffError(event, BffErrorCode.SERVER_ERROR, 503)
    }

    setPasswordUpdateAccessCookie(event, challengeId, 'pending')
    return { step: data.step }
  } catch (error) {
    const statusMessage = getH3ErrorMessage(error)

    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw error
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
