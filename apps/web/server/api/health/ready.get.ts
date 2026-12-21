import { createError } from 'h3'
import { hasValidChallengeCookieConfiguration } from '~/server/utils/auth-challenge-cookie'

export default defineEventHandler((event) => {
  const config = useRuntimeConfig(event)
  if (!hasValidChallengeCookieConfiguration(config.authChallengeCookieName, config.sensitiveReauthCookieName)) {
    throw createError({
      statusCode: 503,
      statusMessage: 'Challenge cookie configuration is missing or invalid',
    })
  }

  return { status: 'ready', service: 'web' }
})
