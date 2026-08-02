import type { H3Event } from 'h3'
import { callAuthServer, isRecord } from '../utils/auth-client'
import { getChallengeCookie } from '../utils/authserver'

interface ChallengeStatusResponse {
  valid: boolean
  type?: string
}

function isChallengeStatusResponse(value: unknown): value is ChallengeStatusResponse {
  if (!isRecord(value) || typeof value.valid !== 'boolean') return false
  return value.type === undefined || typeof value.type === 'string'
}

async function getChallengeStatus(event: H3Event): Promise<ChallengeStatusResponse> {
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
  return result
}

export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook('request', (event) => {
    event.context.getChallengeStatus = () => getChallengeStatus(event)
  })
})
