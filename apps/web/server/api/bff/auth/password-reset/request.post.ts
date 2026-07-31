import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { isPasswordResetMessageResponse } from '~/server/utils/auth-validators'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'

interface PasswordResetRequest {
  email: string
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const raw = await readBody(event)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const body = raw as PasswordResetRequest
  const incomingUserAgent = getRequestHeader(event, 'user-agent')

  if (!body.email || typeof body.email !== 'string' || !EMAIL_RE.test(body.email)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    await callAuthServer(event, '/auth/password-reset/request', {
      validate: isPasswordResetMessageResponse,
      method: 'POST',
      headers: incomingUserAgent ? { 'user-agent': incomingUserAgent } : undefined,
      body: { email: body.email },
    })

    return { status: 'ok', cooldownSeconds: 180, maxRequestsPerCycle: 3, lockSeconds: 1200 }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    if (Object.values(AuthErrorCode).includes(statusMessage as AuthErrorCode)) {
      const { bffCode, status } = mapAuthErrorToBff(statusMessage as AuthErrorCode)
      return sendBffError(event, bffCode, status)
    }

    return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
  }
})
