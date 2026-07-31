import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { clearChallengeCookie, getChallengeCookie } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, requireOrigin, sendBffError } from '~/server/utils/errors'

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const challengeToken = getChallengeCookie(event)
  const incomingUserAgent = getRequestHeader(event, 'user-agent')

  if (!challengeToken) {
    return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
  }

  try {
    await callAuthServer(event, '/auth/email-verification/challenge/resend', {
      expectNoData: true,
      method: 'POST',
      headers: incomingUserAgent ? { 'user-agent': incomingUserAgent } : undefined,
      body: {
        challenge_token: challengeToken,
      },
    })

    // Resend does not consume the challenge: keep the cookie so the same
    // challenge stays valid for the fresh code.
    return { status: 'ok' }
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

    // Differentiated resend rejections — forward as distinct BFF codes so the
    // client can tell cooldown (retry later) apart from limit reached (terminal).
    if (statusMessage === AuthErrorCode.RESEND_COOLDOWN) {
      return sendBffError(event, BffErrorCode.RESEND_COOLDOWN, 429)
    }
    if (statusMessage === AuthErrorCode.RESEND_LIMIT_REACHED) {
      return sendBffError(event, BffErrorCode.RESEND_LIMIT_REACHED, 429)
    }
    if (statusMessage === AuthErrorCode.ACCOUNT_RESEND_LIMIT_REACHED) {
      return sendBffError(event, BffErrorCode.ACCOUNT_RESEND_LIMIT_REACHED, 429)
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

    // Errors thrown by THIS handler carry no authMessage — re-throw untouched.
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
