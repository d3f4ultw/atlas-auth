import { requireOrigin } from '~/server/utils/errors'
import { callAuthServer } from '~/server/utils/auth-client'
import { getRegistrationContinuationCookie } from '~/server/utils/registration-continuation-cookie'

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  const secret = getRegistrationContinuationCookie(event)
  if (secret) {
    await callAuthServer(event, '/auth/registration-continuation/resend', {
      validate: (value): value is { status: string } => typeof value === 'object'
        && value !== null && (value as { status?: unknown }).status === 'accepted',
      method: 'POST',
      body: { continuation_secret: secret },
    })
  }
  return { status: 'ok' }
})
