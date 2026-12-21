import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { isOAuthCapabilities, type OAuthCapabilities } from '~/server/utils/auth-validators'
import { getAuthServerBaseUrl } from '~/server/utils/authserver'
import { fetchAuthServer } from '~/server/utils/authserver-transport'
import { isClientIpBoundaryError } from '~/server/utils/client-ip-request'
import { getH3ErrorMessage } from '~/server/utils/errors'

/**
 * Public capability route. Tells the browser which third-party OAuth
 * providers the AuthServer is currently configured to offer. The route
 * fails closed: any non-rate-limit upstream or validation failure returns
 * `{ google_oauth_enabled: false }` so a hidden Google option (or a
 * misconfigured AuthServer) never leaks into the UI as "available".
 *
 * Client-IP extraction is attempted via `callAuthServer` (which forwards
 * the canonical IP for production rate-limiting). When the direct peer
 * address is unavailable (e.g. local `nuxt dev` where `remoteAddress` is
 * undefined), the route falls back to a direct fetch without the
 * `X-Auth-Client-IP` header. This is safe because the AuthServer's
 * `/auth/oauth/capabilities` endpoint is public, stateless, and does not
 * rate-limit or audit by client IP.
 */
export default defineEventHandler(async (event) => {
  try {
    const data = await callAuthServer(event, '/auth/oauth/capabilities', {
      validate: isOAuthCapabilities,
    })
    return { google_oauth_enabled: data.google_oauth_enabled }
  } catch (err) {
    if (getH3ErrorMessage(err) === AuthErrorCode.RATE_LIMITED) {
      throw err
    }

    if (isClientIpBoundaryError(err)) {
      return await fetchCapabilitiesWithoutClientIp()
    }

    return { google_oauth_enabled: false }
  }
})

async function fetchCapabilitiesWithoutClientIp(): Promise<{ google_oauth_enabled: boolean }> {
  try {
    const url = `${getAuthServerBaseUrl()}/auth/oauth/capabilities`
    const response = await fetchAuthServer(url, {
      headers: { Accept: 'application/json' },
    })

    if (!response.ok) return { google_oauth_enabled: false }

    const parsed: unknown = await response.json()
    if (!parsed || typeof parsed !== 'object') return { google_oauth_enabled: false }

    const envelope = parsed as Record<string, unknown>
    const hasStatus = 'status' in envelope
    const hasError = 'error' in envelope
    if (hasStatus === hasError) return { google_oauth_enabled: false }
    if (hasStatus && envelope.status !== 'ok') return { google_oauth_enabled: false }
    if (hasError) return { google_oauth_enabled: false }

    const payload = envelope.data
    if (!isOAuthCapabilities(payload)) return { google_oauth_enabled: false }

    const caps = payload as OAuthCapabilities
    return { google_oauth_enabled: caps.google_oauth_enabled }
  } catch {
    return { google_oauth_enabled: false }
  }
}
