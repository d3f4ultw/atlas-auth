import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { finalizeBffSession } from '~/server/utils/bff-session-finalization'
import { setChallengeCookie } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { isAuthServerLoginResponse } from '~/server/utils/auth-validators'
import { normalizeAuthUser } from '~/utils/auth-identity'

interface LoginRequest {
  email: string
  password: string
  turnstile_token?: string
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const raw = await readBody(event)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const body = raw as LoginRequest
  const incomingUserAgent = getRequestHeader(event, 'user-agent')

  if (!body.email || typeof body.email !== 'string') {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (!EMAIL_RE.test(body.email)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (!body.password || typeof body.password !== 'string') {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    const response = await callAuthServer(event, '/auth/login', {
      validate: isAuthServerLoginResponse,
      method: 'POST',
      headers: incomingUserAgent ? { 'user-agent': incomingUserAgent } : undefined,
      body: {
        email: body.email,
        password: body.password,
        turnstile_token: body.turnstile_token,
      },
    })

    // 2FA required: store the challenge token in an httpOnly cookie and tell
    // the browser to continue the challenge flow. Never expose the token.
    if (response.challenge_token) {
      setChallengeCookie(event, response.challenge_token)
      if (response.challenge_type === 'email_verification' || response.challenge_type === 'email_verification_login') {
        return { requiresEmailVerification: true }
      }
      return { requires2fa: true }
    }

    // Normal login: create the sealed Auth.js session and return only safe
    // profile fields. Tokens remain server-side inside the encrypted cookie.
    if (response.tokens) {
      const user = normalizeAuthUser(response.user)
      const tokens = {
        accessToken: response.tokens.access_token,
        refreshToken: response.tokens.refresh_token,
      }
      await finalizeBffSession(event, user, tokens, {
        operation: 'login',
        compensation: 'fresh-session',
      })
      return {
        user,
        authenticated: true,
      }
    }

    // Unreachable under normal AuthServer behavior, but treat as server error.
    return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // If it's already a BFF error, re-throw it.
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    // Map AuthServer error codes to client-safe BFF codes.
    if (Object.values(AuthErrorCode).includes(statusMessage as AuthErrorCode)) {
      const { bffCode, status } = mapAuthErrorToBff(statusMessage as AuthErrorCode)
      return sendBffError(event, bffCode, status)
    }

    return {
      error: BffErrorCode.SERVER_ERROR,
      authenticated: false,
    }
  }
})
