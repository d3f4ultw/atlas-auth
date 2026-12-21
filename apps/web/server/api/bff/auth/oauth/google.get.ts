import { getQuery, sendRedirect } from 'h3'
import { clearOAuthReturnPath, setOAuthReturnPath } from '~/server/utils/oauth-return-path'
import { buildAuthServerUrl } from '~/server/utils/authserver'
import { fetchAuthServer } from '~/server/utils/authserver-transport'
import { buildAuthServerHeaders } from '~/server/utils/auth-client-headers'
import { getCanonicalClientIp, isClientIpBoundaryError } from '~/server/utils/client-ip-request'
import { BffErrorCode, getH3ErrorMessage, sendBffError } from '~/server/utils/errors'
import {
  generateOAuthBrowserProof,
  OAUTH_BROWSER_PROOF_HEADER,
  setOAuthBrowserProofCookie,
} from '~/server/utils/oauth-browser-proof'

/**
 * OAuth initiation endpoint. Proxies the browser to the AuthServer's
 * `/auth/oauth/google` handler, which — when Google OAuth is enabled —
 * replies with a 302 to Google's consent screen.
 *
 * This route keeps its OAuth-specific response handling while using the
 * verified AuthServer transport. Its manual response lets the BFF forward the
 * upstream Location header to the browser with `sendRedirect`. The browser
 * itself talks to Google from this point on.
 *
 * On any non-rate-limit failure (OAuth disabled → AuthServer 4xx JSON, network error,
 * unexpected status) we send the browser to `/login?error=oauth` and
 * leak nothing else.
 */
export default defineEventHandler(async (event) => {
  const browserProof = generateOAuthBrowserProof()

  let issuedProof = false
  try {
    const clientIp = getCanonicalClientIp(event)
    const headers = buildAuthServerHeaders({
      headers: {
        [OAUTH_BROWSER_PROOF_HEADER]: browserProof,
      },
    }, clientIp.value)
    const response = await fetchAuthServer(buildAuthServerUrl('/auth/oauth/google'), {
      headers,
      redirect: 'manual',
    })

    if (response.status === 429) {
      return sendBffError(event, BffErrorCode.RATE_LIMITED, 429)
    }

    // 301/302/303/307/308 — forward the upstream Location header to the
    // browser as our own 302. The redirect target is whatever the
    // AuthServer told us (typically Google's consent URL); we don't
    // inspect or modify it.
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location')
      if (location) {
        setOAuthReturnPath(event, getQuery(event).returnTo)
        setOAuthBrowserProofCookie(event, browserProof)
        issuedProof = true
        return sendRedirect(event, location, 302)
      }
    }
  } catch (err) {
    if (getH3ErrorMessage(err) === BffErrorCode.RATE_LIMITED) {
      throw err
    }

    if (isClientIpBoundaryError(err)) {
      return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
    }

    // Network failures or unexpected upstream responses fall through to
    // the generic error redirect below. Never expose the error to the
    // browser.
  } finally {
    if (!issuedProof) clearOAuthReturnPath(event)
  }

  return sendRedirect(event, '/login?error=oauth', 302)
})
