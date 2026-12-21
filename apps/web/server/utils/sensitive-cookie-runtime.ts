import { createError, type H3Event } from 'h3'
import { resolveSensitiveCookieName } from './auth-challenge-cookie'

export function requireSensitiveCookieName(event: H3Event, kind: Parameters<typeof resolveSensitiveCookieName>[1]) {
  const name = resolveSensitiveCookieName(useRuntimeConfig(event).sensitiveReauthCookieName, kind)
  if (!name) {
    throw createError({
      statusCode: 500,
      statusMessage: 'NUXT_SENSITIVE_REAUTH_COOKIE_NAME is missing or invalid',
    })
  }
  return name
}
