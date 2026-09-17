import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { finalizeBffSession } from '~/server/utils/bff-session-finalization'
import { clearChallengeCookie, getChallengeCookie } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, requireOrigin, sendBffError } from '~/server/utils/errors'
import { isAuthServerChallengeResponse } from '~/server/utils/auth-validators'
import { normalizeAuthUser } from '~/utils/auth-identity'

interface ChallengeVerifyRequest {
  code: string
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const body = await readBody<ChallengeVerifyRequest>(event)
  if (typeof body?.code !== 'string' || body.code.trim().length === 0) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  const challengeToken = getChallengeCookie(event)
  if (!challengeToken) {
    return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
  }

  const incomingUserAgent = getRequestHeader(event, 'user-agent')

  try {
    const response = await callAuthServer(event, '/auth/email-verification/challenge/verify', {
      validate: isAuthServerChallengeResponse,
      method: 'POST',
      headers: incomingUserAgent ? { 'user-agent': incomingUserAgent } : undefined,
      body: {
        challenge_token: challengeToken,
        code: body.code,
      },
    })

    if (!response.tokens) {
      clearChallengeCookie(event)
      return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
    }

    const user = normalizeAuthUser(response.user)
    const tokens = {
      accessToken: response.tokens.access_token,
      refreshToken: response.tokens.refresh_token,
    }

    await finalizeBffSession(event, user, tokens, {
      operation: 'email-verification',
      compensation: 'fresh-session',
      clearChallengeOnSuccess: true,
    })

    return {
      user,
      authenticated: true,
    }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)
    const authMessage = (err as Record<string, unknown>)?.authMessage as string ?? ''
    const statusCode = (err as { statusCode?: number })?.statusCode ?? 500

    // Terminal states FIRST — clear the challenge cookie even when the
    // AuthErrorCode statusMessage collides with a BffErrorCode string.
    if (authMessage.includes('challenge not found')) {
      clearChallengeCookie(event)
      return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
    }
    if (authMessage.includes('email already verified')) {
      clearChallengeCookie(event)
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }
    if (statusMessage === AuthErrorCode.RATE_LIMITED) {
      return sendBffError(event, BffErrorCode.RATE_LIMITED, 429)
    }

    // Retryable upstream errors (has an upstream message) — KEEP the cookie.
    // Forward a sanitized error preserving the upstream status when meaningful.
    if (authMessage) {
      const retryableStatus = [400, 403, 429, 503].includes(statusCode) ? statusCode : 400
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, retryableStatus)
    }

    // Errors thrown by THIS handler (e.g. the defensive no-tokens branch)
    // carry no authMessage — re-throw untouched.
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    // Network/unknown — KEEP the cookie.
    if (statusCode === 503) {
      return sendBffError(event, BffErrorCode.NETWORK_ERROR, 503)
    }
    return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
  }
})
