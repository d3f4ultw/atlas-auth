import { deleteCookie, getCookie, setCookie, type H3Event } from 'h3'
import { resolveReturnPath } from '~/utils/post-auth-route'
import {
  OAUTH_BROWSER_PROOF_MAX_AGE,
  OAUTH_BROWSER_PROOF_COOKIE_PATH,
  secureCookieForDeletion,
  secureCookieForRequest,
} from './oauth-browser-proof'

const cookieName = 'advanced-auth.oauth-return-path'
const cookieOptions = {
  httpOnly: true,
  sameSite: 'lax' as const,
  path: OAUTH_BROWSER_PROOF_COOKIE_PATH + '/callback',
}

export function setOAuthReturnPath(event: H3Event, hint: unknown): void {
  const path = resolveReturnPath(hint)
  if (!path) {
    clearOAuthReturnPath(event)
    return
  }

  setCookie(event, cookieName, path, {
    ...cookieOptions,
    secure: secureCookieForRequest(event),
    maxAge: OAUTH_BROWSER_PROOF_MAX_AGE,
  })
}

export function getOAuthReturnPath(event: H3Event): string | null {
  return resolveReturnPath(getCookie(event, cookieName))
}

export function clearOAuthReturnPath(event: H3Event): void {
  deleteCookie(event, cookieName, {
    ...cookieOptions,
    secure: secureCookieForDeletion(event),
  })
}
