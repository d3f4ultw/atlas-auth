import { getRequestHeader } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { isPasswordResetMessageResponse } from '~/server/utils/auth-validators'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'

interface PasswordResetConfirmRequest {
  email: string
  code: string
  new_password: string
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const CODE_RE = /^\d{8}$/
const PASSWORD_MIN_LENGTH = 8
const PASSWORD_MAX_LENGTH = 128

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const raw = await readBody(event)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const body = raw as PasswordResetConfirmRequest
  const incomingUserAgent = getRequestHeader(event, 'user-agent')

  if (!body.email || typeof body.email !== 'string' || !EMAIL_RE.test(body.email)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (!body.code || typeof body.code !== 'string' || !CODE_RE.test(body.code)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (
    !body.new_password ||
    typeof body.new_password !== 'string' ||
    body.new_password.length < PASSWORD_MIN_LENGTH ||
    body.new_password.length > PASSWORD_MAX_LENGTH
  ) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    await callAuthServer(event, '/auth/password-reset/confirm', {
      validate: isPasswordResetMessageResponse,
      method: 'POST',
      headers: incomingUserAgent ? { 'user-agent': incomingUserAgent } : undefined,
      body: { email: body.email, code: body.code, new_password: body.new_password },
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

    return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
  }
})
