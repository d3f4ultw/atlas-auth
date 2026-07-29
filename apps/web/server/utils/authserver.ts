/**
 * AuthServer URL utilities.
 *
 * This module provides server-only helpers for constructing AuthServer
 * (Rust backend) URLs. All sensitive auth operations (login, register,
 * refresh, logout) MUST go through Nitro server routes (`server/api/`)
 * — never through browser-side `useFetch` — so tokens and secrets
 * never reach the client.
 *
 * Phase 14 will implement the actual BFF routes. For now this file
 * only provides URL construction and validation.
 */

import { appendResponseHeader, createError, deleteCookie, getCookie, setCookie, type H3Event } from 'h3'
import { getToken } from '#auth'
import { emitTiming } from '~/server/utils/timing'

/**
 * Returns the AuthServer base URL from runtime config.
 * Server-only — never exposed to the browser.
 * Throws a 500 error if NUXT_AUTH_SERVER_BASE_URL is not configured.
 */
export function getAuthServerBaseUrl(): string {
  const config = useRuntimeConfig()
  const baseUrl = config.authServerBaseUrl as string

  if (!baseUrl) {
    throw createError({
      statusCode: 500,
      statusMessage: 'NUXT_AUTH_SERVER_BASE_URL is not configured',
    })
  }

  return baseUrl.replace(/\/$/, '')
}

/**
 * Builds a full AuthServer API URL from a path.
 * Normalizes leading/trailing slashes.
 */
export function buildAuthServerUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`
  return `${getAuthServerBaseUrl()}${normalizedPath}`
}

/**
 * Decrypted Auth.js JWT session shape.
 *
 * The encrypted cookie stores both the public user profile and the
 * sensitive AuthServer tokens. `requireSession` returns this full shape
 * so that BFF routes can forward the bearer token to AuthServer.
 */
export interface AuthSession {
  id: string
  email: string
  name?: string | null
  accessToken: string
  refreshToken: string
}

export interface AuthJwtUser {
  id: string
  email: string
  name?: string | null
}

export interface AuthJwtTokens {
  accessToken: string
  refreshToken: string
}

/**
 * Reads the sealed Auth.js JWT cookie for the current request and returns
 * the decrypted session (user + tokens).
 *
 * Throws a 401 if the cookie is missing, expired, or does not contain the
 * required user profile and token pair.
 */
export async function requireSession(event: H3Event): Promise<AuthSession> {
  const token = await getToken({ event, secret: process.env.NUXT_SECRET })

  const user = token?.user as AuthJwtUser | undefined
  const tokens = token?.tokens as AuthJwtTokens | undefined

  if (!user?.id || !user?.email || !tokens?.accessToken || !tokens?.refreshToken) {
    throw createError({
      statusCode: 401,
      statusMessage: 'Unauthorized',
    })
  }

  return {
    id: user.id,
    email: user.email,
    name: user.name,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
  }
}

/**
 * Challenge cookie name. The challenge token is the AuthServer UUID that
 * links a pending login or registration to a 2FA or email-verification
 * challenge. It MUST be httpOnly and MUST NOT be exposed in response bodies
 * or query params.
 */
const CHALLENGE_COOKIE_NAME = 'advanced-auth.challenge-token'

/**
 * Sets a short-lived httpOnly cookie with the challenge token.
 */
export function setChallengeCookie(event: H3Event, token: string): void {
  setCookie(event, CHALLENGE_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
    path: '/',
    maxAge: 900, // 15 minutes — matches the AuthServer email_verification challenge TTL
  })
}

/**
 * Reads the challenge token from the httpOnly cookie.
 */
export function getChallengeCookie(event: H3Event): string | undefined {
  return getCookie(event, CHALLENGE_COOKIE_NAME)
}

/**
 * Deletes the challenge cookie.
 */
export function clearChallengeCookie(event: H3Event): void {
  deleteCookie(event, CHALLENGE_COOKIE_NAME, {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
  })
}

interface CsrfResponse {
  csrfToken: string
}

/**
 * Extracts individual `Set-Cookie` values from a fetch-style Headers object.
 *
 * Uses the standard `Headers.getSetCookie()` when available; otherwise falls
 * back to the raw header string. This keeps the BFF compatible with h3
 * versions that do not export `getSetCookies`.
 */
function extractSetCookies(headers: Headers): string[] {
  if (typeof headers.getSetCookie === 'function') {
    return headers.getSetCookie()
  }
  const raw = headers.get('set-cookie') ?? headers.get('Set-Cookie')
  if (!raw) {
    return []
  }
  return [raw]
}

/**
 * Creates an Auth.js session by internally dispatching to the BFF-only
 * credentials callback. The browser never sees the server token or the
 * raw AuthServer tokens; it only receives the Set-Cookie headers produced
 * by Auth.js, which this helper forwards into the response.
 */
export async function createBffSession(
  event: H3Event,
  user: AuthJwtUser,
  tokens: AuthJwtTokens,
  correlationId?: string,
): Promise<void> {
  const _start = performance.now()

  // 1. Fetch a CSRF token from Auth.js. The response also sets the CSRF
  //    cookie, which we must forward to the callback call.
  const _csrf = performance.now()
  const csrfRes = await $fetch.raw<CsrfResponse>('/api/auth/csrf', {
    method: 'GET',
  })
  const csrfToken = csrfRes._data?.csrfToken
  if (!csrfToken) {
    throw createError({ statusCode: 500, statusMessage: 'Missing CSRF token' })
  }
  emitTiming(correlationId ?? 'none', 'bff.session.create.csrf', _csrf)

  const csrfCookies = extractSetCookies(csrfRes.headers)

  // 2. POST to the BFF credentials callback with the server-only token and
  //    the JSON-encoded user/tokens. Auth.js will create the sealed session.
  const _callback = performance.now()
  const callbackRes = await $fetch.raw<unknown>('/api/auth/callback/bff', {
    method: 'POST',
    headers: {
      cookie: csrfCookies.join('; '),
    },
    body: {
      serverToken: process.env.NUXT_SECRET,
      user: JSON.stringify(user),
      tokens: JSON.stringify(tokens),
      csrfToken,
      callbackUrl: '/',
      json: true,
    },
  })
  emitTiming(correlationId ?? 'none', 'bff.session.create.callback', _callback)

  // 3. Forward every Set-Cookie header from the callback into the original
  //    response so the browser stores the sealed session and CSRF cookies.
  for (const cookie of extractSetCookies(callbackRes.headers)) {
    appendResponseHeader(event, 'set-cookie', cookie)
  }

  emitTiming(correlationId ?? 'none', 'bff.session.create.total', _start)
}

/**
 * Clears the Auth.js session cookies. Used on logout and on refresh failure.
 *
 * Clears all six cookie types defined by next-auth@4.21.1 in
 * `defaultCookies()` (see node_modules/next-auth/core/lib/cookie.js):
 *   - session-token   (JWT session — may be chunked if >4KB)
 *   - csrf-token       (CSRF protection)
 *   - callback-url     (post-login redirect target)
 *   - pkce.code_verifier (OAuth PKCE, if applicable)
 *   - state            (OAuth state param)
 *   - nonce            (OAuth nonce)
 *
 * Secure-prefixed variants (`__Secure-` / `__Host-`) are not used because
 * `NEXTAUTH_URL` / `AUTH_ORIGIN` is an http:// URL in local dev.
 */
export function clearBffSession(event: H3Event): void {
  const names = [
    'next-auth.session-token',
    'next-auth.csrf-token',
    'next-auth.callback-url',
    'next-auth.pkce.code_verifier',
    'next-auth.state',
    'next-auth.nonce',
  ]
  const options = {
    path: '/',
    httpOnly: true,
    secure: true,
    sameSite: 'lax' as const,
    maxAge: 0,
  }
  for (const name of names) {
    deleteCookie(event, name, options)
  }
}
