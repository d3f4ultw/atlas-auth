import { createError, type H3Event } from 'h3'
import { AuthErrorCode, callAuthServer } from './auth-client'
import { clearBffSession, type AuthJwtUser, type AuthSession } from './authserver'
import { finalizeBffSession } from './bff-session-finalization'
import { BffErrorCode, getH3ErrorMessage } from './errors'
import { coordinateRefresh } from './refresh-coordinator'
import { isUserObject } from './auth-validators'
import { normalizeAuthUser } from '~/utils/auth-identity'

/**
 * Wraps an AuthServer API call with automatic token-refresh-and-retry.
 *
 * Behaviour:
 *   1. Attempt `operation(accessToken)`.
 *   2. If AuthServer returns `ACCESS_TOKEN_EXPIRED`:
 *      a. Call `POST /auth/refresh` with the stored refresh token.
 *      b. On refresh success → rewrite the sealed cookie via the shared
 *         finalization helper and retry `operation(newAccessToken)`.
 *      c. On refresh failure with `REFRESH_TOKEN_EXPIRED`,
 *         `REFRESH_REUSE_DETECTED`, or `SESSION_REVOKED` → call
 *         `clearBffSession` and throw a 401 with
 *         `BffErrorCode.SESSION_REVOKED`.
 *      d. On any other refresh error (network, etc.) → rethrow the
 *         original access-token error WITHOUT clearing the cookie.
 *   3. If AuthServer returns `SESSION_REVOKED` → clear the cookie and
 *      throw 401 `BffErrorCode.SESSION_REVOKED`.
 *   4. Any other error (network, server, validation, etc.) → rethrow as-is.
 *
 * Callers that want to distinguish an invalidated session from a transient
 * error should catch `statusMessage === BffErrorCode.SESSION_REVOKED`.
 */
export async function withTokenRefresh<T>(
  event: H3Event,
  session: AuthSession,
  operation: (token: string) => Promise<T>,
  options: TokenRefreshOptions = {},
): Promise<T> {
  try {
    return await operation(session.accessToken)
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // Session already revoked — clear cookie and propagate.
    if (statusMessage === AuthErrorCode.SESSION_REVOKED) {
      clearBffSession(event)
      throw createError({
        statusCode: 401,
        statusMessage: BffErrorCode.SESSION_REVOKED,
      })
    }

    // Access token expired — attempt a silent refresh.
    if (statusMessage === AuthErrorCode.ACCESS_TOKEN_EXPIRED) {
      options.onRefresh?.()
      return refreshAndRetry(event, session, operation, options.onTokensRefreshed)
    }

    // Other errors (network, server, validation) — rethrow without clearing.
    throw err
  }
}

export interface TokenRefreshOptions {
  readonly onRefresh?: () => void
  readonly onTokensRefreshed?: (tokens: { accessToken: string; refreshToken: string }) => void
}

async function refreshAndRetry<T>(
  event: H3Event,
  session: AuthSession,
  operation: (token: string) => Promise<T>,
  onTokensRefreshed?: TokenRefreshOptions['onTokensRefreshed'],
): Promise<T> {
  let refreshError: unknown
  try {
    const tokens = await refreshSessionAndFinalize(event, session)
    onTokensRefreshed?.(tokens)

    // Existing callers own terminal errors from the retried request
    return operation(tokens.accessToken)
  } catch (err) {
    refreshError = err
  }

  // Refresh failed — classify the error to decide whether to clear the cookie.
  const statusMessage = getH3ErrorMessage(refreshError)
  if (
    statusMessage === AuthErrorCode.REFRESH_TOKEN_EXPIRED ||
    statusMessage === AuthErrorCode.REFRESH_REUSE_DETECTED ||
    statusMessage === AuthErrorCode.SESSION_REVOKED
  ) {
    clearBffSession(event)
    throw createError({
      statusCode: 401,
      statusMessage: BffErrorCode.SESSION_REVOKED,
    })
  }

  // Network error or other transient refresh failure — rethrow the
  // original refresh error. The access token is still valid on the wire,
  // so clearing the cookie is unwarranted.
  throw refreshError
}

/**
 * Rotates tokens and reconciles the sealed identity with authoritative
 * `/auth/me` data. A transient identity lookup must not turn a successful
 * rotation into a logout, so the old safe projection is retained while the
 * new token pair is sealed. A confirmed id mismatch is session loss.
 */
export async function refreshSessionAndFinalize(
  event: H3Event,
  session: AuthSession,
): Promise<{ accessToken: string; refreshToken: string }> {
  const tokens = await coordinateRefresh(event, session)
  let user: AuthJwtUser = {
    id: session.id,
    email: session.email,
    name: session.name,
    firstName: session.firstName,
    lastName: session.lastName,
  }

  try {
    const authoritative = await callAuthServer(event, '/auth/me', {
      token: tokens.accessToken,
      validate: isUserObject,
    })

    if (authoritative.id !== session.id) {
      throw createError({
        statusCode: 401,
        statusMessage: AuthErrorCode.SESSION_REVOKED,
      })
    }

    user = normalizeAuthUser(authoritative)
  } catch (err) {
    if (getH3ErrorMessage(err) === AuthErrorCode.SESSION_REVOKED) {
      throw err
    }
    console.warn('[BFF refresh identity reconciliation deferred]')
  }

  await finalizeBffSession(event, user, tokens, {
    operation: 'refresh',
    compensation: 'none',
  })

  return tokens
}
