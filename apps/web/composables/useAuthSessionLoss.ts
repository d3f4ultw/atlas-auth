import { clearAuthMe } from '~/composables/useAuthMe'
import { clearPreferences } from '~/composables/usePreferences'
import { clearProfile } from '~/composables/useProfile'
import { clearTwoFactorStatus } from '~/composables/useSecurity'

const AUTH_SESSION_LOSS_IN_PROGRESS_KEY = 'auth-session-loss-in-progress'
const PROFILE_NAVIGATION_HAS_PASSWORD_KEY = 'profile-navigation-has-password'

function readErrorString(value: unknown, key: string): string | null {
  if (!value || typeof value !== 'object') return null
  const candidate = (value as Record<string, unknown>)[key]
  return typeof candidate === 'string' ? candidate : null
}

/** Extracts the client-safe BFF code from h3/$fetch error shapes. */
export function getBffErrorCode(error: unknown): string | null {
  const statusMessage = readErrorString(error, 'statusMessage')
  if (statusMessage) return statusMessage

  const data = error && typeof error === 'object'
    ? (error as Record<string, unknown>).data
    : undefined

  return readErrorString(data, 'statusMessage')
    ?? readErrorString(data, 'error')
    ?? readErrorString(error, 'message')
}

/** Only confirmed session loss may trigger private-state cleanup and redirect. */
export function isConfirmedSessionLoss(error: unknown): boolean {
  const code = getBffErrorCode(error)
  return code === 'SESSION_EXPIRED' || code === 'SESSION_REVOKED'
}

/**
 * Coordinates confirmed client-side session loss across submit handlers and
 * the background auth-refresh plugin. The flag is request-isolated during
 * SSR and shared only by the current browser app instance.
 */
export function useAuthSessionLoss() {
  const isHandlingSessionLoss = useState<boolean>(AUTH_SESSION_LOSS_IN_PROGRESS_KEY, () => false)
  const hasPasswordForNavigation = useState<boolean | null>(PROFILE_NAVIGATION_HAS_PASSWORD_KEY, () => null)
  const route = useRoute()
  const { refresh: refreshAuthState } = useAuth()

  async function handleSessionLoss(): Promise<void> {
    if (isHandlingSessionLoss.value || route.path === '/login') return

    // Set this before the first await so submit-time and background
    // verification failures share one cleanup/redirect transaction.
    isHandlingSessionLoss.value = true

    try {
      hasPasswordForNavigation.value = null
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
