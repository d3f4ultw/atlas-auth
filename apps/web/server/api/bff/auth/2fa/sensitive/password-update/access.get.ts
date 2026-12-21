import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession, type AuthSession } from '~/server/utils/authserver'
import {
  BffErrorCode,
  getH3ErrorMessage,
  mapAuthErrorToBff,
  sendBffError,
} from '~/server/utils/errors'
import {
  clearPasswordUpdateAccessCookie,
  getPasswordUpdateAccessCookie,
} from '~/server/utils/sensitive-reauth-cookie'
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
 * Read-only combined access check. AuthServer decides whether the disabled
 * branch or the active password-update grant branch authorizes the request.
 */
export default defineEventHandler(async (event) => {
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
  const challengeId = getPasswordUpdateAccessCookie(event)

  try {
    await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/password-update/access', {
        method: 'POST',
        token,
        body: challengeId ? { challenge_id: challengeId } : {},
        expectNoData: true,
      }),
    )

    return { status: 'ok' as const }
  } catch (error) {
    const statusMessage = getH3ErrorMessage(error)

    if (statusMessage === BffErrorCode.SESSION_EXPIRED || statusMessage === BffErrorCode.SESSION_REVOKED) {
      clearPasswordUpdateAccessCookie(event)
      throw error
    }

    if (isAuthErrorCode(statusMessage)) {
      if (
        statusMessage === AuthErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED
        || statusMessage === AuthErrorCode.CHALLENGE_INVALID
      ) {
        clearPasswordUpdateAccessCookie(event)
        return sendBffError(event, BffErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED, 403)
      }

      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }

    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw error
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
