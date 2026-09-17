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
  getPasswordUpdateAccessCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  let session: AuthSession
  try {
    session = await requireSession(event)
  } catch {
    clearPasswordUpdateAccessCookie(event)
    return { status: 'ok' as const }
  }
  const challengeId = getPasswordUpdateAccessCookie(event)
  if (!challengeId) {
    clearPasswordUpdateAccessCookie(event)
    return { status: 'ok' as const }
  }

  try {
    await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/password-update/cancel', {
        method: 'POST',
        token,
        body: { challenge_id: challengeId },
        expectNoData: true,
      }),
    )
  } catch (error) {
    const statusMessage = getH3ErrorMessage(error)
    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      if (mapped.bffCode !== BffErrorCode.VALIDATION_ERROR) {
        clearPasswordUpdateAccessCookie(event)
        return sendBffError(event, mapped.bffCode, mapped.status)
      }
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      if (statusMessage !== BffErrorCode.VALIDATION_ERROR) throw error
    } else if (!isAuthErrorCode(statusMessage)) {
      // Cancellation is best-effort. Clearing the private pointer still
      // leaves direct mutation and route access fail-closed at AuthServer.
    }
  } finally {
    clearPasswordUpdateAccessCookie(event)
  }

  return { status: 'ok' as const }
})
