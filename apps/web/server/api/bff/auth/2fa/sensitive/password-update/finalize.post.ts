import { readBody } from 'h3'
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
  setPasswordUpdateAccessCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { isSensitiveReauthFinalizeResponse } from '~/server/utils/auth-validators'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

function isMissingSessionError(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false
  const error = value as Record<string, unknown>
  return error.statusCode === 401 && error.statusMessage === 'Unauthorized'
}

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
  const challengeId = getPasswordUpdateAccessCookie(event)
  if (!challengeId) return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)

  const body = await readBody(event)
  if (!isRecord(body) || typeof body.code !== 'string' || body.code.length === 0) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/password-update/finalize', {
        method: 'POST',
        token,
        body: { challenge_id: challengeId, code: body.code },
        validate: isSensitiveReauthFinalizeResponse,
      }),
    )

    if (data.action !== 'access_password_update') {
      clearPasswordUpdateAccessCookie(event)
      return sendBffError(event, BffErrorCode.SERVER_ERROR, 503)
    }

    // Replace the pending five-minute pointer with a session cookie. No
    // Max-Age is attached to the active view grant, so F5 preserves it but
    // never extends it.
    setPasswordUpdateAccessCookie(event, challengeId, 'active')
    return data
  } catch (error) {
    const statusMessage = getH3ErrorMessage(error)
    if (
      statusMessage === AuthErrorCode.SESSION_REVOKED
    ) {
      clearPasswordUpdateAccessCookie(event)
    }

    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw error
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
