import { AuthErrorCode, callAuthServer, isRecord } from '~/server/utils/auth-client'
import { getChallengeCookie } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, sendBffError } from '~/server/utils/errors'

interface ChallengeStatusResponse {
  valid: boolean
  type?: string
  email?: string
}

function isChallengeStatusResponse(v: unknown): v is ChallengeStatusResponse {
  if (!isRecord(v) || typeof v.valid !== 'boolean') return false
  if (v.valid === true && 'type' in v && typeof v.type !== 'string') return false
  if ('email' in v && typeof v.email !== 'string') return false
  return v.valid || v.email === undefined
}

export default defineEventHandler(async (event) => {
  const challengeToken = getChallengeCookie(event)

  // No cookie → no active challenge.
  if (!challengeToken) {
    return { valid: false }
  }

  try {
    const response = await callAuthServer(event, '/auth/challenge/status', {
      validate: isChallengeStatusResponse,
      method: 'POST',
      body: { challenge_token: challengeToken },
    })

    // Return only valid + type to the browser — never expose the token.
    const result: { valid: boolean; type?: string; email?: string } = { valid: response.valid }
    if (response.type !== undefined) {
      result.type = response.type
    }
    if (response.email !== undefined && response.type === 'email_verification_login') {
      result.email = response.email
    }
    return result
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // Re-throw if already mapped to a BFF error upstream.
    if (statusMessage && Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    // Network failure reaching the AuthServer → 503.
    if (statusMessage === AuthErrorCode.NETWORK_ERROR) {
      return sendBffError(event, BffErrorCode.NETWORK_ERROR, 503)
    }

    // Malformed response, AuthServer internal error, or unexpected → 502.
    return sendBffError(event, BffErrorCode.SERVER_ERROR, 502)
  }
})
