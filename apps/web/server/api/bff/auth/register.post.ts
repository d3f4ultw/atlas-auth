import { getRequestHeader, setResponseHeader, setResponseStatus } from 'h3'
import { normalizeRequiredNamePart } from '~/utils/name-validation'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { setRegistrationContinuationCookie } from '~/server/utils/registration-continuation-cookie'
import { isRegisterResponse } from '~/server/utils/auth-validators'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'

interface RegisterRequest {
  email: string
  password: string
  firstName?: unknown
  lastName?: unknown
  turnstile_token?: string
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const PASSWORD_MIN_LENGTH = 8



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
  const firstName = normalizeRequiredNamePart(body.firstName)
  const lastName = normalizeRequiredNamePart(body.lastName)
  if (!firstName || !lastName) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    const response = await callAuthServer(event, '/auth/register', {
      validate: isRegisterResponse,
      method: 'POST',
      headers: incomingUserAgent ? { 'user-agent': incomingUserAgent } : undefined,
      body: {
        first_name: firstName,
        last_name: lastName,
        email: body.email,
        password: body.password,
        turnstile_token: body.turnstile_token,
      },
    })

    setRegistrationContinuationCookie(event, response.continuation_secret)
    setResponseStatus(event, 202)
    setResponseHeader(event, 'Cache-Control', 'no-store')
    return { status: 'accepted' }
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
