import type { H3Event } from 'h3'
import { AuthErrorCode, callAuthServer } from './auth-client'
import { requireSession, type AuthSession } from './authserver'
import { BffErrorCode, getH3ErrorMessage } from './errors'
import {
  clearPasswordUpdateAccessCookie,
  getPasswordUpdateAccessCookie,
} from './sensitive-reauth-cookie'
import { withTokenRefresh } from './withTokenRefresh'

function isMissingSessionError(value: unknown): boolean {
  if (!value || typeof value !== 'object') return false
  const error = value as Record<string, unknown>
  return error.statusCode === 401 && error.statusMessage === 'Unauthorized'
}

/**
 * Revoke the password-update view grant using only the dedicated cookie.
 * Missing sessions and terminal/stale rows are idempotent; transient
 * upstream failures are rethrown so a client navigation can stay put.
 */
export async function endPasswordUpdateAccess(event: H3Event): Promise<void> {
  const challengeId = getPasswordUpdateAccessCookie(event)
  if (!challengeId) return

  let session: AuthSession
  try {
    session = await requireSession(event)
  } catch (error) {
    if (!isMissingSessionError(error)) throw error
    clearPasswordUpdateAccessCookie(event)
    return
  }

  try {
    await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/password-update/access/end', {
        method: 'POST',
        token,
        body: { challenge_id: challengeId },
        expectNoData: true,
      }),
    )
  } catch (error) {
    const code = getH3ErrorMessage(error)
    if (
      code === AuthErrorCode.CHALLENGE_INVALID
      || code === AuthErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED
      || code === AuthErrorCode.VALIDATION_ERROR
      || code === BffErrorCode.SESSION_EXPIRED
      || code === BffErrorCode.SESSION_REVOKED
    ) {
      clearPasswordUpdateAccessCookie(event)
      return
    }
    throw error
  }

  clearPasswordUpdateAccessCookie(event)
}
