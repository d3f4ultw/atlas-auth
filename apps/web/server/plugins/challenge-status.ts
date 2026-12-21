import { getRequestURL, type H3Event } from 'h3'
import { callAuthServer, isRecord } from '../utils/auth-client'
import { getChallengeCookie } from '../utils/authserver'
import { getRegistrationContinuationCookie } from '../utils/registration-continuation-cookie'

interface ChallengeStatusResponse {
  valid: boolean
  type?: string
  email?: string
}

function isChallengeStatusResponse(value: unknown): value is ChallengeStatusResponse {
  if (!isRecord(value) || typeof value.valid !== 'boolean') return false
  if (value.type !== undefined && typeof value.type !== 'string') return false
  if (value.email !== undefined && typeof value.email !== 'string') return false
  return value.valid || value.email === undefined
}

async function getChallengeStatus(event: H3Event): Promise<ChallengeStatusResponse> {
  if (getRequestURL(event).searchParams.get('codeSent') === '1') {
    const continuationSecret = getRegistrationContinuationCookie(event)
    if (!continuationSecret) return { valid: false }
    const registrationStatus = await callAuthServer(event, '/auth/registration-continuation/status', {
      validate: (value): value is { valid: boolean } => isRecord(value) && typeof value.valid === 'boolean',
      method: 'POST',
      body: { continuation_secret: continuationSecret },
    })
    return { valid: registrationStatus.valid }
  }

  const challengeToken = getChallengeCookie(event)

  if (!challengeToken) {
    return { valid: false }
  }

  const response = await callAuthServer(event, '/auth/challenge/status', {
    validate: isChallengeStatusResponse,
    method: 'POST',
    body: { challenge_token: challengeToken },
  })

  const result: ChallengeStatusResponse = { valid: response.valid }
  if (response.type !== undefined) {
    result.type = response.type
  }
  if (response.email !== undefined && response.type === 'email_verification_login') {
    result.email = response.email
  }
  return result
}

export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook('request', (event) => {
    event.context.getChallengeStatus = () => getChallengeStatus(event)
  })
})
