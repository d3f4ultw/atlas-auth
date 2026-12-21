import { readBody } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import {
  BffErrorCode,
  getH3ErrorMessage,
  mapAuthErrorToBff,
  requireOrigin,
  sendBffError,
} from '~/server/utils/errors'
import {
  clearSensitiveReauthAccessCookie,
  clearSensitiveReauthCookie,
  getSensitiveReauthAccessCookie,
  getSensitiveReauthCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  const session = await requireSession(event)
  const body = await readBody(event).catch(() => undefined)
  const isAccessPurpose = isRecord(body) && body.purpose === 'access'
  const challengeId = isAccessPurpose
    ? getSensitiveReauthAccessCookie(event)
    : getSensitiveReauthCookie(event)
  const clearChallengeCookie = isAccessPurpose
    ? clearSensitiveReauthAccessCookie
    : clearSensitiveReauthCookie

  if (!challengeId) {
    clearChallengeCookie(event)
    return { status: 'ok' as const }
  }

  try {
    await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/cancel', {
        method: 'POST',
        token,
        body: { challenge_id: challengeId },
        expectNoData: true,
      }),
    )
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // Keep AuthServer errors in the Auth namespace until they are mapped;
    // SERVER_ERROR otherwise collides with the BFF pass-through value.
    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      if (mapped.bffCode !== BffErrorCode.VALIDATION_ERROR) {
        clearChallengeCookie(event)
        return sendBffError(event, mapped.bffCode, mapped.status)
      }
    }

    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      if (statusMessage !== BffErrorCode.VALIDATION_ERROR) {
        clearChallengeCookie(event)
        throw err
      }
      return { status: 'ok' as const }
    }
    // Cancellation is best-effort; expiry and final single-use checks remain
    // authoritative even if the request races shutdown or a stale handle.
  } finally {
    clearChallengeCookie(event)
  }

  return { status: 'ok' as const }
})
