import { isConfirmedSessionLoss, useAuthSessionLoss } from '~/composables/useAuthSessionLoss'

const PASSWORD_UPDATE_PATH = '/profile/password/update'

function isPasswordUpdatePath(path: string): boolean {
  return path === PASSWORD_UPDATE_PATH
}

export default defineNuxtPlugin(() => {
  const router = useRouter()
  const { handleSessionLoss } = useAuthSessionLoss()
  let endInFlight: Promise<void> | null = null
  let accessProbeInFlight: Promise<void> | null = null

  async function endGrant(): Promise<void> {
    if (endInFlight) return endInFlight

    endInFlight = $fetch('/api/bff/auth/2fa/sensitive/password-update/access/end', {
      method: 'POST',
      credentials: 'same-origin',
    }).then(() => undefined).finally(() => {
      endInFlight = null
    })

    return endInFlight
  }

  async function validateCurrentPage(): Promise<void> {
    if (!isPasswordUpdatePath(router.currentRoute.value.path)) return
    if (accessProbeInFlight) return accessProbeInFlight

    accessProbeInFlight = $fetch('/api/bff/auth/2fa/sensitive/password-update/access', {
      method: 'GET',
      credentials: 'same-origin',
    }).then(() => undefined).catch(async (error) => {
      if (isConfirmedSessionLoss(error)) {
        await handleSessionLoss()
        return
      }

      // Invalid/revoked/unknown access is deliberately silent. The route
      // middleware and final mutation remain the authoritative boundaries.
      await navigateTo('/profile/password', { replace: true })
    }).finally(() => {
      accessProbeInFlight = null
    })

    return accessProbeInFlight
  }

  router.beforeEach(async (to, from) => {
    if (!isPasswordUpdatePath(from.path) || isPasswordUpdatePath(to.path)) return

    try {
      await endGrant()
    } catch {
      // A protected view must not be left while the server is unable to
      // revoke its grant. Aborting keeps the user on the current page for a
      // retry and does not rely on an unload request.
      return abortNavigation()
    }
  })

  window.addEventListener('focus', () => {
    void validateCurrentPage()
  })
  window.addEventListener('pageshow', () => {
    // pageshow is also the bfcache restoration fallback; the access probe is
    // read-only and never recreates or extends a grant.
    void validateCurrentPage()
  })
})
