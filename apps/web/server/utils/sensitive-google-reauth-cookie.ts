import { createError, deleteCookie, getCookie, setCookie, type H3Event } from 'h3'
import { resolveAuthChallengeCookieName } from './auth-challenge-cookie'
import { secureCookieForDeletion, secureCookieForRequest } from './oauth-browser-proof'

const COOKIE_PATH = '/api/bff/auth/2fa/sensitive/google'
const COOKIE_MAX_AGE = 300
const BROWSER_PROOF_SUFFIX = '.google-proof'
const TRANSACTION_SUFFIX = '.google-transaction'

function baseCookieName(event: H3Event): string {
  const name = resolveAuthChallengeCookieName(
    useRuntimeConfig(event).sensitiveReauthCookieName,
  )
  if (!name) {
    throw createError({
      statusCode: 500,
      statusMessage: 'NUXT_SENSITIVE_REAUTH_COOKIE_NAME is missing or invalid',
    })
  }
  return name
}

function cookieOptions(event: H3Event) {
  return {
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: secureCookieForRequest(event),
    path: COOKIE_PATH,
    maxAge: COOKIE_MAX_AGE,
  }
}

function browserProofName(event: H3Event): string {
  return `${baseCookieName(event)}${BROWSER_PROOF_SUFFIX}`
}

function transactionName(event: H3Event): string {
  return `${baseCookieName(event)}${TRANSACTION_SUFFIX}`
}

export function setSensitiveGoogleReauthCookies(
  event: H3Event,
  browserProof: string,
  transactionId: string,
): void {
  setCookie(event, browserProofName(event), browserProof, cookieOptions(event))
  setCookie(event, transactionName(event), transactionId, cookieOptions(event))
}

export function getSensitiveGoogleBrowserProof(event: H3Event): string | undefined {
  return getCookie(event, browserProofName(event))
}

export function getSensitiveGoogleTransactionId(event: H3Event): string | undefined {
  return getCookie(event, transactionName(event))
}

export function clearSensitiveGoogleReauthCookies(event: H3Event): void {
  const options = {
    path: COOKIE_PATH,
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: secureCookieForDeletion(event),
  }
  deleteCookie(event, browserProofName(event), options)
  deleteCookie(event, transactionName(event), options)
}
