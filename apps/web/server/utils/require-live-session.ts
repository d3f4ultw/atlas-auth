import { AuthErrorCode, callAuthServer } from './auth-client'
import { clearBffSession, requireSession, type AuthSession } from './authserver'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, sendBffError } from './errors'
import { isUserObject } from './auth-validators'
import { withTokenRefresh } from './withTokenRefresh'
import type { H3Event } from 'h3'

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

function isBffErrorCode(value: unknown): value is BffErrorCode {
  return typeof value === 'string' && Object.values(BffErrorCode).includes(value as BffErrorCode)
}

/**
 * Requires both a structurally valid Auth.js session and a live, matching
 * AuthServer session before a web-owned user-data route may continue.
 *
 * The /auth/me probe deliberately runs through withTokenRefresh so access
 * token rotation, refresh coordination, cookie rewriting, and hard-session
 * loss semantics remain owned by the existing shared infrastructure.
 */
export async function requireLiveSession(event: H3Event): Promise<AuthSession> {
  const session = await requireSession(event)

  try {
    const user = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/me', { token, validate: isUserObject }),
    )

    // The sealed cookie and the authoritative bearer response must identify
    // the same account before any web database query is allowed.
    if (user.id !== session.id) {
      clearBffSession(event)
      return sendBffError(event, BffErrorCode.SESSION_REVOKED, 401)
    }

    return session
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // withTokenRefresh has already cleared the BFF session for confirmed
    // revocation and has converted it to a typed BFF error.
    if (isBffErrorCode(statusMessage)) {
      throw err
    }

    // Preserve the existing AuthErrorCode -> BffErrorCode distinction,
    // including transient NETWORK_ERROR versus confirmed session loss.
    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }

    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
}
