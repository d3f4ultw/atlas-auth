import { createError, type H3Event } from 'h3'
import { callAuthServer } from './auth-client'
import {
  clearChallengeCookie,
  createBffSession,
  type AuthJwtTokens,
  type AuthJwtUser,
} from './authserver'
import { BffErrorCode } from './errors'

export type BffSessionFinalizationOperation =
  | 'login'
  | 'email-verification'
  | '2fa'
  | 'oauth'
  | 'refresh'

export interface FinalizeBffSessionOptions {
  readonly operation: BffSessionFinalizationOperation
  /** Fresh Rust sessions can be revoked without affecting an existing one. */
  readonly compensation: 'fresh-session' | 'none'
  /** Set only after Rust has consumed a challenge and issued fresh tokens. */
  readonly clearChallengeOnSuccess?: boolean
  readonly correlationId?: string
}

function isNetworkFailure(error: unknown): boolean {
  return error !== null && typeof error === 'object'
    && 'statusCode' in error
    && (error as { statusCode?: unknown }).statusCode === 503
}

function finalizationError(error: unknown): never {
  throw createError({
    statusCode: isNetworkFailure(error) ? 503 : 500,
    statusMessage: isNetworkFailure(error)
      ? BffErrorCode.NETWORK_ERROR
      : BffErrorCode.SERVER_ERROR,
  })
}

/**
 * Best-effort compensation for a fresh Rust session that cannot be exposed
 * through Auth.js. The raw refresh token is accepted only inside this
 * server-only helper and is never logged or returned.
 */
export async function bestEffortRevokeFreshSession(
  event: H3Event,
  refreshToken: string,
  operation: BffSessionFinalizationOperation,
): Promise<boolean> {
  try {
    await callAuthServer(event, '/auth/logout', {
      method: 'POST',
      body: { refresh_token: refreshToken },
      expectNoData: true,
      signal: AbortSignal.timeout(5000),
    })
    console.info('[BFF session finalization compensation succeeded]', { operation })
    return true
  } catch {
    console.error('[BFF session finalization compensation failed]', { operation })
    return false
  }
}

/**
 * Completes the server-side boundary between an AuthServer result and the
 * browser's sealed Auth.js session cookie.
 *
 * `createBffSession` validates and stages the Auth.js cookie set before it
 * mutates the outer response. This wrapper owns route-specific compensation
 * and consumed-challenge cleanup, so no caller can report authentication
 * success after Auth.js finalization failed.
 */
export async function finalizeBffSession(
  event: H3Event,
  user: AuthJwtUser,
  tokens: AuthJwtTokens,
  options: FinalizeBffSessionOptions,
): Promise<void> {
  try {
    await createBffSession(event, user, tokens, options.correlationId)

    if (options.clearChallengeOnSuccess) {
      clearChallengeCookie(event)
    }
    return
  } catch (error) {
    if (options.clearChallengeOnSuccess) {
      // Rust has already consumed the challenge by the time this helper is
      // called. The cookie is stale on any finalization failure and must not
      // remain as a misleading replay path.
      try {
        clearChallengeCookie(event)
      } catch {
        console.error('[BFF session finalization challenge cleanup failed]', {
          operation: options.operation,
        })
      }
    }

    if (options.compensation === 'fresh-session') {
      console.error('[BFF session finalization failed; compensation attempted]', {
        operation: options.operation,
      })
      await bestEffortRevokeFreshSession(event, tokens.refreshToken, options.operation)
    } else {
      console.error('[BFF session finalization failed]', { operation: options.operation })
    }

    finalizationError(error)
  }
}
