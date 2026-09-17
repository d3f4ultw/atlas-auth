import {
  createError,
  deleteCookie,
  getCookie,
  setCookie,
  type H3Event,
} from 'h3'
import { resolveAuthChallengeCookieName } from './auth-challenge-cookie'

// The route middleware must validate the access grant during the target page's
// SSR request as well as through the BFF during client navigation. A root path
// is therefore required for the access cookie. Mutation state has a separate
// cookie name so a one-shot action handle can never substitute for page access.
const SENSITIVE_REAUTH_COOKIE_PATH = '/'
const SENSITIVE_REAUTH_ACCESS_COOKIE_PATH = '/'
const SENSITIVE_REAUTH_COOKIE_MAX_AGE = 300
const SENSITIVE_REAUTH_MUTATION_COOKIE_MAX_AGE = 1_800
const SENSITIVE_REAUTH_ACCESS_VISIT_MAX_AGE = 1_800
const SENSITIVE_REAUTH_ACCESS_COOKIE_SUFFIX = '.access'
const PASSWORD_UPDATE_ACCESS_COOKIE_SUFFIX = '.password-update'

function getSensitiveReauthCookieName(event: H3Event): string {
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

function getSensitiveReauthAccessCookieName(event: H3Event): string {
  const name = resolveAuthChallengeCookieName(
    `${getSensitiveReauthCookieName(event)}${SENSITIVE_REAUTH_ACCESS_COOKIE_SUFFIX}`,
  )

  if (!name) {
    throw createError({
      statusCode: 500,
      statusMessage: 'derived sensitive re-auth access cookie name is invalid',
    })
  }

  return name
}

function getPasswordUpdateAccessCookieName(event: H3Event): string {
  const name = resolveAuthChallengeCookieName(
    `${getSensitiveReauthCookieName(event)}${PASSWORD_UPDATE_ACCESS_COOKIE_SUFFIX}`,
  )

  if (!name) {
    throw createError({
      statusCode: 500,
      statusMessage: 'derived password-update access cookie name is invalid',
    })
  }

  return name
}

export function setSensitiveReauthCookie(event: H3Event, handle: string): void {
  setCookie(event, getSensitiveReauthCookieName(event), handle, {
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
    path: SENSITIVE_REAUTH_COOKIE_PATH,
    // Mutation challenges inherit the active management visit's server-side
    // deadline, so their browser pointer must not disappear after five
    // minutes while the modal is still open.
    maxAge: SENSITIVE_REAUTH_MUTATION_COOKIE_MAX_AGE,
  })
}

export function getSensitiveReauthCookie(event: H3Event): string | undefined {
  return getCookie(event, getSensitiveReauthCookieName(event))
}

export function clearSensitiveReauthCookie(event: H3Event): void {
  deleteCookie(event, getSensitiveReauthCookieName(event), {
    path: SENSITIVE_REAUTH_COOKIE_PATH,
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
  })
}

export function setSensitiveReauthAccessCookie(event: H3Event, handle: string): void {
  setCookie(event, getSensitiveReauthAccessCookieName(event), handle, {
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
    path: SENSITIVE_REAUTH_ACCESS_COOKIE_PATH,
    // Access confirmation remains a pending password challenge until the
    // successful password transition rewrites it as a visit cookie.
    maxAge: SENSITIVE_REAUTH_COOKIE_MAX_AGE,
  })
}

/**
 * Rewrite the same opaque access handle after password verification. The
 * browser cookie lifetime follows the server-side visit deadline rather than
 * the 300-second pending-challenge deadline.
 */
export function setSensitiveReauthAccessVisitCookie(event: H3Event, handle: string): void {
  setCookie(event, getSensitiveReauthAccessCookieName(event), handle, {
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
    path: SENSITIVE_REAUTH_ACCESS_COOKIE_PATH,
    maxAge: SENSITIVE_REAUTH_ACCESS_VISIT_MAX_AGE,
  })
}

export function getSensitiveReauthAccessCookie(event: H3Event): string | undefined {
  return getCookie(event, getSensitiveReauthAccessCookieName(event))
}

export function clearSensitiveReauthAccessCookie(event: H3Event): void {
  deleteCookie(event, getSensitiveReauthAccessCookieName(event), {
    path: SENSITIVE_REAUTH_ACCESS_COOKIE_PATH,
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
  })
}

/**
 * Store the opaque password-update challenge/grant pointer. Pending factor
 * challenges use the existing five-minute challenge lifetime. The promoted
 * view grant is a session cookie with no product Max-Age; AuthServer's live
 * session and server-side row remain authoritative.
 */
export function setPasswordUpdateAccessCookie(
  event: H3Event,
  handle: string,
  state: 'pending' | 'active',
): void {
  const name = getPasswordUpdateAccessCookieName(event)
  const options = {
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: true,
    path: '/',
  }

  if (state === 'pending') {
    setCookie(event, name, handle, {
      ...options,
      maxAge: SENSITIVE_REAUTH_COOKIE_MAX_AGE,
    })
    return
  }

  // Deliberately omit maxAge/Expires for the active view grant. F5 keeps the
  // session cookie; no access probe or focus/pageshow handler may refresh it.
  setCookie(event, name, handle, options)
}

export function getPasswordUpdateAccessCookie(event: H3Event): string | undefined {
  return getCookie(event, getPasswordUpdateAccessCookieName(event))
}

export function clearPasswordUpdateAccessCookie(event: H3Event): void {
  deleteCookie(event, getPasswordUpdateAccessCookieName(event), {
    path: '/',
    httpOnly: true,
    sameSite: 'lax',
    secure: true,
  })
}
