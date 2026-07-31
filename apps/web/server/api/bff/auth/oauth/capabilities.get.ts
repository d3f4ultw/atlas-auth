import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { isOAuthCapabilities } from '~/server/utils/auth-validators'
import { getH3ErrorMessage } from '~/server/utils/errors'

/**
 * Public capability route. Tells the browser which third-party OAuth
 * providers the AuthServer is currently configured to offer. The route
 * fails closed: any non-rate-limit upstream or validation failure returns
 * `{ google_oauth_enabled: false }` so a hidden Google option (or a
 * misconfigured AuthServer) never leaks into the UI as "available".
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

    return { google_oauth_enabled: false }
  }
})
