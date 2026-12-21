import type { H3Event } from 'h3'
import { AuthErrorCode, callAuthServer } from './auth-client'
import { requireSession, type AuthSession } from './authserver'
import { BffErrorCode, getH3ErrorMessage } from './errors'
import {
  clearSensitiveReauthAccessCookie,
  getSensitiveReauthAccessCookie,
} from './sensitive-reauth-cookie'
import { withTokenRefresh } from './withTokenRefresh'

/**
 * End the current page-access visit through AuthServer and clear only its
 * HttpOnly cookie. Missing sessions, stale handles, and already-terminal
 * rows are treated as idempotent success; transient upstream failures are
 * rethrown so a client-side navigation can remain on the protected page and
 * retry rather than silently preserving authorization after an exit.
 */
export async function endTwoFactorManagementVisit(event: H3Event): Promise<void> {
  const challengeId = getSensitiveReauthAccessCookie(event)
  if (!challengeId) return

  let session: AuthSession
  try {
    session = await requireSession(event)
  } catch {
    // There is no live session that could use this grant. Remove the stale
    // pointer without touching any unrelated Auth.js/session state.
    clearSensitiveReauthAccessCookie(event)
    return
  }

  try {
    await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/access/end', {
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
      || code === AuthErrorCode.VALIDATION_ERROR
      || code === BffErrorCode.SESSION_EXPIRED
      || code === BffErrorCode.SESSION_REVOKED
    ) {
      clearSensitiveReauthAccessCookie(event)
      return
    }
    throw error
  }

  clearSensitiveReauthAccessCookie(event)
}
