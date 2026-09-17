import { AuthErrorCode } from '~/server/utils/auth-client'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { endTwoFactorManagementVisit } from '~/server/utils/end-two-factor-management-visit'

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

/**
 * End the current Two-Factor management visit. The helper reads only the
 * access-purpose HttpOnly cookie and keeps mutation challenge state intact.
 */
export default defineEventHandler(async (event) => {
  requireOrigin(event)

  try {
    await endTwoFactorManagementVisit(event)
    return { status: 'ok' as const }
  } catch (error) {
    const code = getH3ErrorMessage(error)

    // Resolve AuthServer SERVER_ERROR before the overlapping BFF code check.
    if (isAuthErrorCode(code)) {
      const mapped = mapAuthErrorToBff(code)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (Object.values(BffErrorCode).includes(code as BffErrorCode)) throw error
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
