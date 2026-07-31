import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { clearBffSession, clearChallengeCookie, createBffSession, getChallengeCookie } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, requireOrigin, sendBffError } from '~/server/utils/errors'
import { isAuthServerChallengeResponse } from '~/server/utils/auth-validators'

interface ChallengeRequest {
  code: string
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const raw = await readBody(event)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const body = raw as ChallengeRequest
  const challengeToken = getChallengeCookie(event)
  const incomingUserAgent = getRequestHeader(event, 'user-agent')

  if (!challengeToken) {
    clearChallengeCookie(event)
    return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
  }

  try {
    const response = await callAuthServer(event, '/auth/2fa/challenge/verify', {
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
      clearBffSession(event)
      return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
    }

    const user = response.user
    const tokens = {
      accessToken: response.tokens.access_token,
      refreshToken: response.tokens.refresh_token,
    }

    clearChallengeCookie(event)
    await createBffSession(event, user, tokens)

    return {
      user: { id: user.id, email: user.email, name: user.name },
      authenticated: true,
    }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // Re-throw if already a BFF error.
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    if (statusMessage === AuthErrorCode.CHALLENGE_INVALID) {
      return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
    }

    clearChallengeCookie(event)
    return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
  }
})
