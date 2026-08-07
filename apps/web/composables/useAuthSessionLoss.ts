import { clearAuthMe } from '~/composables/useAuthMe'
import { clearPreferences } from '~/composables/usePreferences'
import { clearProfile } from '~/composables/useProfile'
import { clearTwoFactorStatus } from '~/composables/useSecurity'

const AUTH_SESSION_LOSS_IN_PROGRESS_KEY = 'auth-session-loss-in-progress'

/**
 * Coordinates confirmed client-side session loss across submit handlers and
 * the background auth-refresh plugin. The flag is request-isolated during
 * SSR and shared only by the current browser app instance.
 */
export function useAuthSessionLoss() {
  const isHandlingSessionLoss = useState<boolean>(AUTH_SESSION_LOSS_IN_PROGRESS_KEY, () => false)
  const route = useRoute()
  const { refresh: refreshAuthState } = useAuth()

  async function handleSessionLoss(): Promise<void> {
    if (isHandlingSessionLoss.value || route.path === '/login') return

    // Set this before the first await so submit-time and background
    // verification failures share one cleanup/redirect transaction.
    isHandlingSessionLoss.value = true

    try {
      clearAuthMe()
      clearTwoFactorStatus()
      clearPreferences()
      clearProfile()

      try {
        await refreshAuthState()
      } catch {
        // The BFF response already confirmed the session is unusable.
      }

      try {
        await navigateTo('/login', { replace: true })
      } catch {
        // A concurrent navigation may reject this transition.
      }
    } finally {
      isHandlingSessionLoss.value = false
    }
  }

  return { handleSessionLoss }
}
