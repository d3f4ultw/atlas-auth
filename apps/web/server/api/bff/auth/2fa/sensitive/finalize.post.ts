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
  clearSensitiveReauthCookie,
  getSensitiveReauthCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isSensitiveReauthFinalizeResponse } from '~/server/utils/auth-validators'

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  const session = await requireSession(event)
  const challengeId = getSensitiveReauthCookie(event)
  if (!challengeId) return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)

  const body = await readBody(event)
  if (!isRecord(body) || typeof body.code !== 'string' || body.code.length === 0) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/finalize', {
        method: 'POST',
        token,
        body: { challenge_id: challengeId, code: body.code },
        validate: isSensitiveReauthFinalizeResponse,
      }),
    )
    clearSensitiveReauthCookie(event)
    return data
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)
    if (statusMessage === BffErrorCode.SESSION_EXPIRED || statusMessage === BffErrorCode.SESSION_REVOKED) {
      clearSensitiveReauthCookie(event)
    }

    // AuthServer SERVER_ERROR must be mapped before the BFF overlap check.
    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw err
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
