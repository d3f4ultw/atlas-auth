import { getBffErrorCode, isConfirmedSessionLoss } from '~/composables/useAuthSessionLoss'

interface PasswordUpdateAuthMe {
  readonly authenticated?: boolean
  readonly user?: {
    readonly has_password?: boolean
  }
}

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

function isAuthenticatedWithLocalPassword(value: PasswordUpdateAuthMe): boolean {
  if (!value || typeof value !== 'object') return false

  const response = value as PasswordUpdateAuthMe
  return response.authenticated !== false
    && response.user?.has_password === true
}

/**
 * Protect the dedicated password-update page on both SSR and client
 * navigation. AuthServer decides whether the disabled-2FA branch or the
 * session-bound password-update grant branch authorizes the request.
 */
export default defineNuxtRouteMiddleware(async () => {
  const requestFetch = import.meta.server ? useRequestFetch() : $fetch

  try {
    const me = await requestFetch<PasswordUpdateAuthMe>('/api/bff/auth/me', {
      method: 'GET',
      credentials: 'same-origin',
    })

    if (!isAuthenticatedWithLocalPassword(me)) {
      if (me.authenticated === false || !me.user) {
        return navigateTo('/login', { replace: true })
      }

      return navigateTo('/profile/settings', { replace: true })
    }

    await requestFetch('/api/bff/auth/2fa/sensitive/password-update/access', {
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

    // Missing, invalid, revoked, or otherwise incomplete password-update
    // access fails closed without rendering the dedicated form.
    return navigateTo('/profile/password', { replace: true })
  }
})
