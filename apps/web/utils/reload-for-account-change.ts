import { clearAuthMe } from '~/composables/useAuthMe'
import { clearPreferences } from '~/composables/usePreferences'
import { clearProfile } from '~/composables/useProfile'
import { clearTwoFactorStatus } from '~/composables/useSecurity'

/** Clears account-scoped browser state without changing the Auth.js session */
export function clearAccountState(): void {
  clearAuthMe()
  clearPreferences()
  clearProfile()
  clearTwoFactorStatus()
  useState<boolean | null>('profile-navigation-has-password', () => null).value = null
}

export function reloadForAccountChange(): void {
  useNuxtApp().$adminOperations?.clearSession()
  clearAccountState()
  window.location.reload()
}
