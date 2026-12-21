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
 *
 * allow: SIZE_OK — the logout-session-sync eval seam slices clearBffSession
 * out of this file in isolation, so its cookie-matrix helpers must stay
 * nested in the function body; extraction to a sibling module would break
 * the sanctioned test seam (see .omo/notepads/logout-production-session-sync).
 */

import {
  createError,
  deleteCookie,
  getCookie,
  getRequestHeader,
  getResponseHeader,
  setCookie,
  setResponseHeader,
  splitCookiesString,
  type H3Event,
} from 'h3'
import { getToken } from '#auth'
import { emitTiming } from '~/server/utils/timing'
import { resolveAuthChallengeCookieName } from './auth-challenge-cookie'
import { getRequiredServerSecret } from './server-secret'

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
  firstName?: string | null
  lastName?: string | null
  accessToken: string
  refreshToken: string
}

export interface AuthJwtUser {
  id: string
  email: string
  name?: string | null
  firstName?: string | null
  lastName?: string | null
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
  const token = await getToken({ event, secret: getRequiredServerSecret() })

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
    firstName: user.firstName,
    lastName: user.lastName,
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken,
  }
}

/**
 * Resolves the request's server-configured challenge-cookie namespace.
 * Missing or malformed configuration fails closed before h3 can read or
 * serialize a cookie.
 */
function getChallengeCookieName(event: H3Event): string {
  const name = resolveAuthChallengeCookieName(
    useRuntimeConfig(event).authChallengeCookieName,
  )

  if (!name) {
    throw createError({
      statusCode: 500,
      statusMessage: 'NUXT_AUTH_CHALLENGE_COOKIE_NAME is missing or invalid',
    })
  }

  return name
}

/**
 * Sets a short-lived httpOnly cookie with the challenge token.
 */
export function setChallengeCookie(event: H3Event, token: string): void {
  setCookie(event, getChallengeCookieName(event), token, {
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
  return getCookie(event, getChallengeCookieName(event))
}

/**
 * Deletes the challenge cookie.
 */
export function clearChallengeCookie(event: H3Event): void {
  deleteCookie(event, getChallengeCookieName(event), {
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
    return headers.getSetCookie().flatMap(cookie => splitCookiesString(cookie))
  }
  const raw = headers.get('set-cookie') ?? headers.get('Set-Cookie')
  if (!raw) {
    return []
  }
  return splitCookiesString(raw)
}

function authJsSessionCookieBase(): string {
  let useSecureCookies = false
  try {
    useSecureCookies = new URL(process.env.AUTH_ORIGIN ?? 'http://localhost:3001/api/auth').protocol === 'https:'
  } catch {
    // Keep the local HTTP default when AUTH_ORIGIN is malformed. The callback
    // will still fail closed if it does not emit the corresponding cookie.
  }
  return useSecureCookies
    ? '__Secure-next-auth.session-token'
    : 'next-auth.session-token'
}

interface ParsedSetCookie {
  readonly name: string
  readonly value: string
}

function parseSetCookie(cookie: string): ParsedSetCookie | undefined {
  const [firstPair = ''] = cookie.split(';', 1)
  const separator = firstPair.indexOf('=')
  if (separator <= 0) return undefined

  const name = firstPair.slice(0, separator).trim()
  const value = firstPair.slice(separator + 1).trim()
  if (!name || !value) return undefined

  const isDeletion = /(?:^|;)\s*max-age\s*=\s*0(?:;|$)/i.test(cookie)
    || /(?:^|;)\s*expires\s*=\s*thu,\s*01\s+jan\s+1970/i.test(cookie)
  if (isDeletion) return undefined

  return { name, value }
}

/**
 * Authenticated BFF responses require a real Auth.js session-token cookie.
 * Auth.js may emit one cookie or contiguous numeric chunks when the JWT is
 * large. Auxiliary cookies alone, empty/deletion cookies, and incomplete
 * chunk sequences are not authentication success.
 */
export function hasUsableAuthJsSessionCookie(cookies: readonly string[]): boolean {
  const base = authJsSessionCookieBase()
  const parsed = cookies
    .map(parseSetCookie)
    .filter((cookie): cookie is ParsedSetCookie => cookie !== undefined)

  if (parsed.some(cookie => cookie.name === base)) {
    return true
  }

  const chunks = parsed
    .filter(cookie => cookie.name.startsWith(`${base}.`))
    .map(cookie => cookie.name.slice(base.length + 1))
    .filter(suffix => /^\d+$/.test(suffix))
    .map(Number)

  if (chunks.length === 0 || !chunks.includes(0)) return false

  const uniqueChunks = new Set(chunks)
  const maxChunk = Math.max(...uniqueChunks)
  return uniqueChunks.size === maxChunk + 1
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
      serverToken: getRequiredServerSecret(),
      user: JSON.stringify(user),
      tokens: JSON.stringify(tokens),
      csrfToken,
      callbackUrl: '/',
      json: true,
    },
  })
  emitTiming(correlationId ?? 'none', 'bff.session.create.callback', _callback)

  // 3. Stage and validate every callback cookie before mutating the outer
  // response. A successful HTTP callback without a session-token cookie is
  // not an authenticated session and must fail closed.
  const callbackCookies = extractSetCookies(callbackRes.headers)
  if (!hasUsableAuthJsSessionCookie(callbackCookies)) {
    console.error('[BFF Auth.js session finalization missing session cookie]')
    throw createError({
      statusCode: 500,
      statusMessage: 'Auth.js session cookie missing',
    })
  }

  // Commit the complete staged set in one response-header operation. This
  // preserves unrelated cookies already staged by the outer BFF handler and
  // avoids per-cookie mutation before validation has succeeded.
  const existingHeader = getResponseHeader(event, 'set-cookie')
  const existingCookies = existingHeader === undefined || existingHeader === null
    ? []
    : splitCookiesString(existingHeader as string | string[])
  setResponseHeader(event, 'set-cookie', [...existingCookies, ...callbackCookies])

  emitTiming(correlationId ?? 'none', 'bff.session.create.total', _start)
}

/**
 * Clears the Auth.js session cookies. Used on logout and on refresh failure.
 *
 * Covers all six cookie types defined by next-auth@4.21.1 in
 * `defaultCookies()` (see node_modules/next-auth/core/lib/cookie.js):
 *   - session-token   (JWT session — may be chunked if >4KB)
 *   - csrf-token       (CSRF protection)
 *   - callback-url     (post-login redirect target)
 *   - pkce.code_verifier (OAuth PKCE, if applicable)
 *   - state            (OAuth state param)
 *   - nonce            (OAuth nonce)
 *
 * The deletion target set is the union of:
 *   1. The expected NextAuth v4 name matrix derived from the effective
 *      `AUTH_ORIGIN` — HTTPS origins issue `__Secure-` prefixed cookies (with
 *      `__Host-` reserved exclusively for csrf-token), HTTP origins issue
 *      unprefixed `next-auth.*` names. Matrix names are deleted even when
 *      absent from the request (deletion is idempotent).
 *   2. Every valid NextAuth v4 name actually present in the incoming Cookie
 *      header, in either prefix family — so stale/mixed cookies are cleared
 *      even when `AUTH_ORIGIN` and the browser state disagree.
 *
 * Only the session-token base names may carry numeric chunk suffixes
 * (`<name>.0`, `.1`, ...); every chunk present in the request is expired.
 * Invalid `__Host-next-auth.*` combinations (anything except csrf-token) are
 * never emitted.
 *
 * The helpers are nested inside the function body on purpose: the
 * logout-session-sync test seam evaluates this function in isolation.
 */
export function clearBffSession(event: H3Event): void {
  const baseNames = [
    'session-token',
    'csrf-token',
    'callback-url',
    'pkce.code_verifier',
    'state',
    'nonce',
  ] as const

  // Derive the prefix/Secure matrix from the effective AUTH_ORIGIN, falling
  // back to the local HTTP development origin when it is missing or
  // unparsable (useSecureCookies = false).
  const deriveUseSecureCookies = (): boolean => {
    try {
      return new URL(process.env.AUTH_ORIGIN ?? 'http://localhost:3001/api/auth').protocol === 'https:'
    } catch {
      return false
    }
  }
  const useSecureCookies = deriveUseSecureCookies()

  // Valid NextAuth v4 name for a base name under a given Secure mode.
  // `__Host-` is valid exclusively for csrf-token; every other HTTPS name
  // uses `__Secure-`. No other `__Host-next-auth.*` combination exists.
  const matrixName = (name: string, secure: boolean): string => {
    if (!secure) return `next-auth.${name}`
    return name === 'csrf-token' ? `__Host-next-auth.csrf-token` : `__Secure-next-auth.${name}`
  }

  // Session-token base names in both prefix families — the only names that
  // may carry numeric chunk suffixes.
  const sessionTokenBases = [
    matrixName('session-token', false),
    matrixName('session-token', true),
  ] as const

  // Every valid NextAuth v4 cookie name across both origin families.
  const validNames = new Set<string>([
    ...baseNames.map(name => matrixName(name, false)),
    ...baseNames.map(name => matrixName(name, true)),
  ])

  const isSessionTokenChunk = (name: string): boolean =>
    sessionTokenBases.some(
      base => name.startsWith(`${base}.`) && /^\d+$/.test(name.slice(base.length + 1)),
    )

  // Parse the incoming Cookie header by name only — cookie values are never
  // trusted, logged, or forwarded.
  const incomingNames = new Set<string>()
  const cookieHeader = getRequestHeader(event, 'cookie') ?? ''
  for (const pair of cookieHeader.split(';')) {
    const separator = pair.indexOf('=')
    const name = (separator < 0 ? pair : pair.slice(0, separator)).trim()
    if (validNames.has(name) || isSessionTokenChunk(name)) {
      incomingNames.add(name)
    }
  }

  // Union: the expected matrix for the effective origin (even when absent)
  // plus every valid NextAuth name actually present on the request.
  const targets = new Set<string>([
    ...baseNames.map(name => matrixName(name, useSecureCookies)),
    ...incomingNames,
  ])

  const options = {
    path: '/',
    httpOnly: true,
    secure: useSecureCookies,
    sameSite: 'lax' as const,
    maxAge: 0,
  }
  for (const name of targets) {
    deleteCookie(event, name, options)
  }
}
