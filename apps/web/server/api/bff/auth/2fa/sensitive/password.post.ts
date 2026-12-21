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
  setSensitiveReauthAccessVisitCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isSensitiveReauthPasswordResponse } from '~/server/utils/auth-validators'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isAccessPurpose(value: unknown): boolean {
  return isRecord(value) && value.purpose === 'access'
}

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

function clearSelectedSensitiveCookie(event: Parameters<typeof getSensitiveReauthAccessCookie>[0], accessPurpose: boolean): void {
  if (accessPurpose) clearSensitiveReauthAccessCookie(event)
  else clearSensitiveReauthCookie(event)
}

function isSessionLossCode(value: string | undefined): boolean {
  return value === AuthErrorCode.ACCESS_TOKEN_EXPIRED
    || value === AuthErrorCode.REFRESH_TOKEN_EXPIRED
    || value === AuthErrorCode.REFRESH_REUSE_DETECTED
    || value === AuthErrorCode.SESSION_REVOKED
    || value === BffErrorCode.SESSION_EXPIRED
    || value === BffErrorCode.SESSION_REVOKED
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  const session = await requireSession(event)
  const body = await readBody(event)
  if (!isRecord(body) || typeof body.password !== 'string' || body.password.length === 0) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  // The purpose only selects which server-owned HttpOnly pointer is read.
  // AuthServer still validates the selected challenge's action, user, live
  // session, expiry, and password state, so browser input cannot authorize a
  // different operation or bypass password verification.
  const accessPurpose = isAccessPurpose(body)
  const challengeId = accessPurpose
    ? getSensitiveReauthAccessCookie(event)
    : getSensitiveReauthCookie(event)
  if (!challengeId) return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)

  try {
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/password', {
        method: 'POST',
        token,
        body: { challenge_id: challengeId, password: body.password },
        validate: isSensitiveReauthPasswordResponse,
      }),
    )

    // AuthServer promotes the access row into a visit in the same successful
    // password transition. Refresh the same opaque HttpOnly pointer with the
    // bounded visit lifetime; mutation cookies inherit that active visit
    // lifetime instead of starting a separate 300-second clock.
    if (isAccessPurpose(body) && data.step === 'access') {
      setSensitiveReauthAccessVisitCookie(event, challengeId)
    }

    return data
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // Resolve the AuthServer namespace before the overlapping BFF namespace;
    // otherwise AuthErrorCode.SERVER_ERROR would escape as generic BFF 500.
    if (isAuthErrorCode(statusMessage)) {
      if (statusMessage === AuthErrorCode.CHALLENGE_INVALID) {
        clearSelectedSensitiveCookie(event, accessPurpose)
        return sendBffError(event, BffErrorCode.SENSITIVE_TRANSACTION_EXPIRED, 400)
      }
      if (isSessionLossCode(statusMessage)) {
        clearSelectedSensitiveCookie(event, accessPurpose)
      }
      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (isSessionLossCode(statusMessage)) {
      clearSelectedSensitiveCookie(event, accessPurpose)
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw err
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
