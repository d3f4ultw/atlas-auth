import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { isRegisterAcceptedResponse } from '~/server/utils/auth-validators'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'

interface RegisterRequest {
  email: string
  password: string
  name?: string
  turnstile_token?: string
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const PASSWORD_MIN_LENGTH = 8
const NAME_MAX_LENGTH = 100

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const raw = await readBody(event)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const body = raw as RegisterRequest
  const incomingUserAgent = getRequestHeader(event, 'user-agent')

  if (!body.email || typeof body.email !== 'string') {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (!EMAIL_RE.test(body.email)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (!body.password || typeof body.password !== 'string' || body.password.length < PASSWORD_MIN_LENGTH) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (body.name !== undefined && (typeof body.name !== 'string' || body.name.length > NAME_MAX_LENGTH)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    await callAuthServer('/auth/register', {
      validate: isRegisterAcceptedResponse,
      method: 'POST',
      headers: incomingUserAgent ? { 'user-agent': incomingUserAgent } : undefined,
      body: {
        email: body.email,
        password: body.password,
        name: body.name,
        turnstile_token: body.turnstile_token,
      },
    })

    return { status: 'ok' }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    if (Object.values(AuthErrorCode).includes(statusMessage as AuthErrorCode)) {
      const { bffCode, status } = mapAuthErrorToBff(statusMessage as AuthErrorCode)
      return sendBffError(event, bffCode, status)
    }

    return { error: BffErrorCode.SERVER_ERROR }
  }
})
