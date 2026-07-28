import { createError, type H3Event } from 'h3'
import { AuthErrorCode, callAuthServer } from './auth-client'
import { clearBffSession, createBffSession, type AuthSession } from './authserver'
import { BffErrorCode, getH3ErrorMessage } from './errors'
import { isTokenResponse } from './auth-validators'

/**
 * Wraps an AuthServer API call with automatic token-refresh-and-retry.
 *
 * Behaviour:
 *   1. Attempt `operation(accessToken)`.
 *   2. If AuthServer returns `ACCESS_TOKEN_EXPIRED`:
 *      a. Call `POST /auth/refresh` with the stored refresh token.
 *      b. On refresh success → rewrite the sealed cookie via
 *         `createBffSession` and retry `operation(newAccessToken)`.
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
      return refreshAndRetry(event, session, operation)
    }

    // Other errors (network, server, validation) — rethrow without clearing.
    throw err
  }
}

async function refreshAndRetry<T>(
  event: H3Event,
  session: AuthSession,
  operation: (token: string) => Promise<T>,
): Promise<T> {
  let refreshError: unknown
  try {
    const response = await callAuthServer(
      '/auth/refresh',
      {
        method: 'POST',
        body: { refresh_token: session.refreshToken },
        validate: isTokenResponse,
      },
    )

    const tokens = {
      accessToken: response.access_token,
      refreshToken: response.refresh_token,
    }

    await createBffSession(
      event,
      { id: session.id, email: session.email, name: session.name },
      tokens,
    )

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
