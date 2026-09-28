import { setResponseHeader } from 'h3'
import { AuthErrorCode, callAuthServer, isRecord } from '~/server/utils/auth-client'
import { getRegistrationContinuationCookie } from '~/server/utils/registration-continuation-cookie'
import { BffErrorCode, getH3ErrorMessage, sendBffError } from '~/server/utils/errors'

export default defineEventHandler(async (event) => {
  setResponseHeader(event, 'Cache-Control', 'no-store')
  const secret = getRegistrationContinuationCookie(event)
  if (!secret) return { valid: false }
  try {
    return await callAuthServer(event, '/auth/registration-continuation/status', {
      validate: (value): value is { valid: boolean } => isRecord(value) && typeof value.valid === 'boolean',
      method: 'POST',
      body: { continuation_secret: secret },
    })
  }
  catch (error) {
    if (getH3ErrorMessage(error) === AuthErrorCode.NETWORK_ERROR) {
      return sendBffError(event, BffErrorCode.NETWORK_ERROR, 503)
    }
    return sendBffError(event, BffErrorCode.SERVER_ERROR, 502)
  }
})
