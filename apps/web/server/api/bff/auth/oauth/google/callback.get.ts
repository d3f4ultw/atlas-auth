import { getQuery, getRequestHeader, sendRedirect } from 'h3'
import {
  buildAuthServerUrl,
  setChallengeCookie,
} from '~/server/utils/authserver'
import { fetchAuthServer } from '~/server/utils/authserver-transport'
import { finalizeBffSession } from '~/server/utils/bff-session-finalization'
import { buildAuthServerHeaders } from '~/server/utils/auth-client-headers'
import { getCanonicalClientIp, isClientIpBoundaryError } from '~/server/utils/client-ip-request'
import { isOAuthCallbackResponse } from '~/server/utils/auth-validators'
import { BffErrorCode, getH3ErrorMessage, sendBffError } from '~/server/utils/errors'
import { emitTiming, genCorrelationId } from '~/server/utils/timing'
import { clearOAuthReturnPath, getOAuthReturnPath } from '~/server/utils/oauth-return-path'
import { resolveRequestedPostAuthRoute } from '~/utils/post-auth-route'
import { normalizeAuthUser } from '~/utils/auth-identity'
import {
  clearOAuthBrowserProofCookie,
  getOAuthBrowserProofCookie,
  OAUTH_BROWSER_PROOF_HEADER,
} from '~/server/utils/oauth-browser-proof'

export default defineEventHandler(async (event) => {
  const correlationId = genCorrelationId()
  const _start = performance.now()

  try {
    const runtimeConfig = useRuntimeConfig(event)
    const returnTo = getOAuthReturnPath(event)
    const postAuthRoute = resolveRequestedPostAuthRoute(returnTo, runtimeConfig.public.postAuthRoute)
    const browserProof = getOAuthBrowserProofCookie(event)

    if (!browserProof) {
      return sendRedirect(event, '/login?error=oauth', 302)
    }

    const query = getQuery(event)
    const code = query.code
    const state = query.state
    const error = query.error

    // Determine upstream path based on available params.
    // Normal flow: code + state. Provider errors: error + state.
    let upstreamPath: string

    if (typeof code === 'string' && typeof state === 'string') {
      upstreamPath = `/auth/oauth/google/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`
    } else if (typeof error === 'string' && typeof state === 'string') {
      upstreamPath = `/auth/oauth/google/callback?error=${encodeURIComponent(error)}&state=${encodeURIComponent(state)}`
    } else {
      return sendRedirect(event, '/login?error=oauth', 302)
    }

    const incomingUserAgent = getRequestHeader(event, 'user-agent')
    const callbackUrl = buildAuthServerUrl(upstreamPath)
    const clientIp = getCanonicalClientIp(event)
    const headers = buildAuthServerHeaders({
      headers: {
        Accept: 'application/json',
        'X-Correlation-Id': correlationId,
        [OAUTH_BROWSER_PROOF_HEADER]: browserProof,
        ...(incomingUserAgent
          ? { 'user-agent': incomingUserAgent }
          : {}),
      },
    }, clientIp.value)

    const _forward = performance.now()
    const upstreamResponse = await fetchAuthServer(callbackUrl, {
      method: 'GET',
      headers,
      redirect: 'manual',
    })

    if (!upstreamResponse.ok) {
      if (upstreamResponse.status === 429) {
        return sendBffError(event, BffErrorCode.RATE_LIMITED, 429)
      }

      if (upstreamResponse.status !== 409) {
        console.error('[Google OAuth callback failed]', {
          status: upstreamResponse.status,
        })
      }

      const loginError = upstreamResponse.status === 409
        ? 'oauth_account_conflict'
        : 'oauth'

      return sendRedirect(event, `/login?error=${loginError}`, 302)
    }

    const payload: unknown = await upstreamResponse
      .json()
      .catch(() => undefined)

    emitTiming(correlationId, 'bff.oauth.callback.forward', _forward)

    if (!isOAuthCallbackResponse(payload)) {
      console.error('[Google OAuth callback payload invalid]', {
        parsedType:
          payload === null
            ? 'null'
            : Array.isArray(payload)
              ? 'array'
              : typeof payload,
      })

      return sendRedirect(event, '/login?error=oauth', 302)
    }

    // 2FA required: persist the challenge token in a short-lived httpOnly
    // cookie and redirect to the existing 2FA challenge page. The token is
    // never written to the URL, response body, or logs.
    if (payload.challenge_token) {
      setChallengeCookie(event, payload.challenge_token)
      const destination = returnTo
        ? '/2fa/challenge?' + new URLSearchParams({ returnTo })
        : '/2fa/challenge'
      return sendRedirect(event, destination, 302)
    }

    // Validator enforces tokens+session XOR challenge_token+challenge_type;
    // defensive guard for TypeScript narrowing of the optional `tokens` field.
    if (!payload.tokens) {
      console.error('[Google OAuth callback payload invalid]', {
        reason: 'missing tokens after validation',
      })
      return sendRedirect(event, '/login?error=oauth', 302)
    }

    const user = normalizeAuthUser(payload.user)

    const tokens = {
      accessToken: payload.tokens.access_token,
      refreshToken: payload.tokens.refresh_token,
    }

    const _sess = performance.now()
    await finalizeBffSession(event, user, tokens, {
      operation: 'oauth',
      compensation: 'fresh-session',
      correlationId,
    })
    emitTiming(correlationId, 'bff.oauth.callback.create_session', _sess)

    return sendRedirect(event, postAuthRoute, 302)
  } catch (err) {
    if (getH3ErrorMessage(err) === BffErrorCode.RATE_LIMITED) {
      throw err
    }

    if (isClientIpBoundaryError(err)) {
      return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
    }

    console.error('[Google OAuth callback failed]')

    return sendRedirect(event, '/login?error=oauth', 302)
  } finally {
    try {
      clearOAuthBrowserProofCookie(event)
      clearOAuthReturnPath(event)
    } catch {
      // Cleanup must never replace the existing generic OAuth response. A
      // valid deployment has a configured public origin, so this is only a
      // last-resort diagnostic for an invalid runtime configuration.
      console.error('[Google OAuth browser proof cleanup failed]')
    }
    emitTiming(correlationId, 'bff.oauth.callback.total', _start)
  }
})
