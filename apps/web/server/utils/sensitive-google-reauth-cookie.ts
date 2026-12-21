import { deleteCookie, getCookie, setCookie, type H3Event } from 'h3'
import { requireSensitiveCookieName } from './sensitive-cookie-runtime'
import { secureCookieForDeletion, secureCookieForRequest } from './oauth-browser-proof'

const COOKIE_PATH = '/api/bff/auth/2fa/sensitive/google'
const COOKIE_MAX_AGE = 300
function cookieOptions(event: H3Event) {
  return {
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: secureCookieForRequest(event),
    path: COOKIE_PATH,
    maxAge: COOKIE_MAX_AGE,
  }
}

export function setSensitiveGoogleReauthCookies(
  event: H3Event,
  browserProof: string,
  transactionId: string,
): void {
  setCookie(event, requireSensitiveCookieName(event, 'googleProof'), browserProof, cookieOptions(event))
  setCookie(event, requireSensitiveCookieName(event, 'googleTransaction'), transactionId, cookieOptions(event))
}

export function getSensitiveGoogleBrowserProof(event: H3Event): string | undefined {
  return getCookie(event, requireSensitiveCookieName(event, 'googleProof'))
}

export function getSensitiveGoogleTransactionId(event: H3Event): string | undefined {
  return getCookie(event, requireSensitiveCookieName(event, 'googleTransaction'))
}

export function clearSensitiveGoogleReauthCookies(event: H3Event): void {
  const options = {
    path: COOKIE_PATH,
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: secureCookieForDeletion(event),
  }
  deleteCookie(event, requireSensitiveCookieName(event, 'googleProof'), options)
  deleteCookie(event, requireSensitiveCookieName(event, 'googleTransaction'), options)
}
