import {
  createError,
  deleteCookie,
  getCookie,
  setCookie,
  type H3Event,
} from 'h3'
import { randomBytes } from 'node:crypto'

export const OAUTH_BROWSER_PROOF_HEADER = 'X-Auth-OAuth-Browser-Proof'
export const OAUTH_BROWSER_PROOF_COOKIE_NAME = 'advanced-auth.oauth-browser-proof'
export const OAUTH_BROWSER_PROOF_COOKIE_PATH = '/api/bff/auth/oauth/google'
export const OAUTH_BROWSER_PROOF_MAX_AGE = 600

/**
 * Generates the opaque browser binding for one OAuth initiation. The raw
 * value is held only by the server and the browser's HttpOnly cookie jar.
 */
export function generateOAuthBrowserProof(): string {
  return randomBytes(32).toString('base64url')
}

export function secureCookieForRequest(event: H3Event): boolean {
  const config = useRuntimeConfig(event)
  const appEnv = typeof config.appEnv === 'string'
    ? config.appEnv.trim().toLowerCase()
    : ''
  const publicWebUrl = config.public?.webUrl

  if (typeof publicWebUrl !== 'string' || publicWebUrl.trim() === '') {
    throw createError({
      statusCode: 500,
      statusMessage: 'OAuth browser proof public origin is missing',
    })
  }

  let origin: URL
  try {
    origin = new URL(publicWebUrl)
  } catch {
    throw createError({
      statusCode: 500,
      statusMessage: 'OAuth browser proof public origin is invalid',
    })
  }

  if (origin.protocol === 'https:') return true

  if (origin.protocol === 'http:' && appEnv === 'development') {
    return false
  }

  throw createError({
    statusCode: 500,
    statusMessage: 'OAuth browser proof requires an HTTPS public origin',
  })
}

export function secureCookieForDeletion(event: H3Event): boolean {
  try {
    return secureCookieForRequest(event)
  } catch {
    // A malformed production origin must fail closed for issuance, but a
    // terminal callback should still expire a proof that may already exist.
    try {
      const appEnv = useRuntimeConfig(event).appEnv
      return typeof appEnv !== 'string' || appEnv.trim().toLowerCase() !== 'development'
    } catch {
      return true
    }
  }
}

export function setOAuthBrowserProofCookie(event: H3Event, proof: string): void {
  setCookie(event, OAUTH_BROWSER_PROOF_COOKIE_NAME, proof, {
    httpOnly: true,
    sameSite: 'lax',
    secure: secureCookieForRequest(event),
    path: OAUTH_BROWSER_PROOF_COOKIE_PATH,
    maxAge: OAUTH_BROWSER_PROOF_MAX_AGE,
  })
}

export function getOAuthBrowserProofCookie(event: H3Event): string | undefined {
  return getCookie(event, OAUTH_BROWSER_PROOF_COOKIE_NAME)
}

export function clearOAuthBrowserProofCookie(event: H3Event): void {
  deleteCookie(event, OAUTH_BROWSER_PROOF_COOKIE_NAME, {
    path: OAUTH_BROWSER_PROOF_COOKIE_PATH,
    httpOnly: true,
    sameSite: 'lax',
    secure: secureCookieForDeletion(event),
  })
}
