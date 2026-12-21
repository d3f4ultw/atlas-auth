import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { finalizeBffSession } from '~/server/utils/bff-session-finalization'
import { clearRegistrationContinuationCookie, getRegistrationContinuationCookie } from '~/server/utils/registration-continuation-cookie'
import { BffErrorCode, getH3ErrorMessage, requireOrigin, sendBffError } from '~/server/utils/errors'
import { isAuthServerChallengeResponse } from '~/server/utils/auth-validators'
import { normalizeAuthUser } from '~/utils/auth-identity'

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  const body = await readBody<{ code?: unknown }>(event)
  const secret = getRegistrationContinuationCookie(event)
  if (typeof body?.code !== 'string' || !secret) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    const response = await callAuthServer(event, '/auth/registration-continuation/verify', {
      validate: isAuthServerChallengeResponse,
      method: 'POST',
      headers: getRequestHeader(event, 'user-agent')
        ? { 'user-agent': getRequestHeader(event, 'user-agent')! }
        : undefined,
      body: { continuation_secret: secret, code: body.code },
    })
    if (!response.tokens) return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    const user = normalizeAuthUser(response.user)
    await finalizeBffSession(event, user, {
      accessToken: response.tokens.access_token,
      refreshToken: response.tokens.refresh_token,
    }, {
      operation: 'email-verification',
      compensation: 'fresh-session',
      clearChallengeOnSuccess: false,
    })
    clearRegistrationContinuationCookie(event)
    return { user, authenticated: true }
  }
  catch (error) {
    const message = getH3ErrorMessage(error)
    const status = (error as { statusCode?: number })?.statusCode ?? 500
    if (message === AuthErrorCode.RATE_LIMITED || status === 429) {
      return sendBffError(event, BffErrorCode.RATE_LIMITED, 429)
    }
    if (message === AuthErrorCode.NETWORK_ERROR || status === 503) {
      return sendBffError(event, BffErrorCode.NETWORK_ERROR, 503)
    }
    // Queued, neutral, incorrect, invalid, and expired proofs all share this response.
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
})
