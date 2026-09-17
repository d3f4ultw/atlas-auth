import { getBffErrorCode, isConfirmedSessionLoss } from '~/composables/useAuthSessionLoss'

function getErrorStatus(error: unknown): number | null {
  if (!error || typeof error !== 'object') return null

  const candidate = error as Record<string, unknown>
  if (typeof candidate.statusCode === 'number') return candidate.statusCode
  if (typeof candidate.status === 'number') return candidate.status

  const data = candidate.data
  if (data && typeof data === 'object') {
    const nested = data as Record<string, unknown>
    if (typeof nested.statusCode === 'number') return nested.statusCode
    if (typeof nested.status === 'number') return nested.status
  }

  return null
}

/**
 * Blocks every SSR and client-side entry to the combined Two-Factor route
 * until AuthServer has accepted the current password-backed access grant.
 *
 * SSR uses Nuxt's request-aware fetch so the incoming Auth.js and sensitive
 * re-auth cookies reach the internal BFF route. Client navigation uses the
 * same-origin fetch path and never receives a browser-readable grant token.
 */
export default defineNuxtRouteMiddleware(async () => {
  try {
    const requestFetch = import.meta.server ? useRequestFetch() : $fetch
    await requestFetch('/api/bff/auth/2fa/sensitive/access', {
      method: 'GET',
      credentials: 'same-origin',
    })
    return
  } catch (error) {
    const code = getBffErrorCode(error)
    const status = getErrorStatus(error)

    if (
      status === 401
      || code === 'UNAUTHORIZED'
      || isConfirmedSessionLoss(error)
    ) {
      return navigateTo('/login', { replace: true })
    }

    // No grant, expired grant, malformed grant, and every other access-check
    // failure fail closed without rendering the protected page.
    return navigateTo('/profile/authentication', { replace: true })
  }
})
