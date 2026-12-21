/**
 * Owns the client-side lifecycle of the Two-Factor management visit.
 *
 * The visit is ended before Vue Router leaves the protected section. This is
 * deliberately global so individual links and pages cannot forget to revoke
 * it, while same-section navigation and hydration do not trigger cleanup.
 * A persisted bfcache page is revalidated on pageshow so Back/Forward cannot
 * restore a previously ended management view without a fresh server check.
 */

const TWO_FACTOR_MANAGEMENT_PATH = '/profile/authentication/two-factor'

function isTwoFactorManagementPath(path: string): boolean {
  return path === TWO_FACTOR_MANAGEMENT_PATH || path.startsWith(`${TWO_FACTOR_MANAGEMENT_PATH}/`)
}

export default defineNuxtPlugin(() => {
  const router = useRouter()
  let endInFlight: Promise<void> | null = null

  async function endVisit(): Promise<void> {
    if (endInFlight) return endInFlight

    endInFlight = $fetch('/api/bff/auth/2fa/sensitive/access/end', {
      method: 'POST',
      credentials: 'same-origin',
    }).then(() => undefined).finally(() => {
      endInFlight = null
    })

    return endInFlight
  }

  async function validateRestoredPage(): Promise<void> {
    if (!isTwoFactorManagementPath(router.currentRoute.value.path)) return

    try {
      await $fetch('/api/bff/auth/2fa/sensitive/access', {
        method: 'GET',
        credentials: 'same-origin',
      })
    } catch {
      // A bfcache restore does not necessarily execute Nuxt route middleware.
      // Any failed server validation therefore returns to the non-sensitive
      // parent before the restored page can be used for management.
      await navigateTo('/profile/authentication', { replace: true })
    }
  }

  router.beforeEach(async (to, from) => {
    if (!isTwoFactorManagementPath(from.path) || isTwoFactorManagementPath(to.path)) return

    try {
      await endVisit()
    } catch {
      // Do not leave a still-authorized visit behind when the end operation
      // could not reach AuthServer. The user remains on the protected page
      // and can retry the navigation.
      return abortNavigation()
    }
  })

  window.addEventListener('pageshow', (event) => {
    if (event.persisted) void validateRestoredPage()
  })
})
