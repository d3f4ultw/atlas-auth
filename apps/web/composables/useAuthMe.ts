import { appendResponseHeader } from 'h3'
import type { AuthIdentity } from '~/utils/auth-identity'
import { visibleAsyncError } from '~/utils/async-state'

export const AUTH_ME_KEY = 'auth-me'

export interface AuthMeUser extends Partial<AuthIdentity> {
  readonly has_password?: boolean
  readonly email_verified_at?: string | null
}

export interface AuthMeResponse {
  readonly user?: AuthMeUser
  readonly authenticated?: boolean
}

/**
 * Shared authenticated-user data for the current Nuxt request/app instance.
 *
 * The stable async-data key deduplicates the layout, navigation, and page
 * consumers. The auth-refresh plugin intentionally remains a separate fresh
 * `$fetch` verifier and must not use this cached entry.
 */
export function useAuthMe() {
  const event = useRequestEvent()

  const authMe = useFetch<AuthMeResponse>('/api/bff/auth/me', {
    key: AUTH_ME_KEY,
    onResponse({ response }) {
      if (!event) return
      for (const cookie of response.headers.getSetCookie?.() ?? []) {
        appendResponseHeader(event, 'set-cookie', cookie)
      }
    },
  })
  const { data, pending, error: rawError, refresh } = authMe

  return {
    data,
    pending,
    error: computed(() => visibleAsyncError(data.value, rawError.value)),
    refresh,
    ready: authMe.then(() => undefined),
  }
}

export function clearAuthMe(): void {
  useNuxtApp().$admin.clear()
  clearNuxtData(AUTH_ME_KEY)
}

export function refreshAuthMe(): Promise<void> {
  return refreshNuxtData(AUTH_ME_KEY)
}
