import { AuthErrorCode } from '~/server/utils/auth-client'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { endPasswordUpdateAccess } from '~/server/utils/end-password-update-access'

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  try {
    await endPasswordUpdateAccess(event)
    return { status: 'ok' as const }
  } catch (error) {
    const statusMessage = getH3ErrorMessage(error)
    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw error
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
