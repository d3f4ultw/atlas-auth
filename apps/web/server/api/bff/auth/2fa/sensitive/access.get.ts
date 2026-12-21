import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import {
  BffErrorCode,
  getH3ErrorMessage,
  mapAuthErrorToBff,
  sendBffError,
} from '~/server/utils/errors'
import {
  clearSensitiveReauthAccessCookie,
  getSensitiveReauthAccessCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

/**
 * Read-only server-side validation of the current Two-Factor page grant.
 *
 * This route intentionally does not require an Origin header: it mutates no
 * state, and an initial SSR request or a bookmark may not carry Origin or
 * Referer. The grant itself is still protected by the authenticated session,
 * the HttpOnly cookie, and AuthServer's user/session/action/expiry checks.
 */
export default defineEventHandler(async (event) => {
  const session = await requireSession(event)
  const challengeId = getSensitiveReauthAccessCookie(event)

  if (!challengeId) {
    clearSensitiveReauthAccessCookie(event)
    return sendBffError(event, BffErrorCode.TWO_FACTOR_ACCESS_REQUIRED, 403)
  }

  try {
    await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/access', {
        method: 'POST',
        token,
        body: { challenge_id: challengeId },
        expectNoData: true,
      }),
    )

    return { status: 'ok' as const }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    if (statusMessage === BffErrorCode.SESSION_EXPIRED || statusMessage === BffErrorCode.SESSION_REVOKED) {
      clearSensitiveReauthAccessCookie(event)
      throw err
    }

    if (isAuthErrorCode(statusMessage)) {
      if (statusMessage === AuthErrorCode.CHALLENGE_INVALID) {
        clearSensitiveReauthAccessCookie(event)
        return sendBffError(event, BffErrorCode.TWO_FACTOR_ACCESS_REQUIRED, 403)
      }

      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }

    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
