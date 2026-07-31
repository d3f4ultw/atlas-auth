/**
 * Shared OAuth-capabilities source of truth for login and register pages.
 *
 * Both pages read the same public BFF endpoint and share the same Nuxt
 * payload entry through an explicit stable key so that SSR hydration always
 * matches the server payload and neither page issues a duplicate request.
 *
 * Fail-closed: any upstream or network failure resolves to
 * `{ google_oauth_enabled: false }` so a hidden Google option never leaks
 * into the UI as "available".
 */

export interface OAuthCapabilities {
  readonly google_oauth_enabled: boolean
}

export async function useOAuthCapabilities() {
  const {
    data: oauthCapabilities,
    pending: oauthCapabilitiesPending,
  } = await useFetch<OAuthCapabilities>('/api/bff/auth/oauth/capabilities', {
    key: 'oauth-capabilities',
    default: () => ({ google_oauth_enabled: false }),
  })

  const googleOAuthEnabled = computed(() => oauthCapabilities.value?.google_oauth_enabled === true)
  const showGoogleOAuthSection = computed(() => oauthCapabilitiesPending.value || googleOAuthEnabled.value)

  return {
    oauthCapabilities,
    oauthCapabilitiesPending,
    googleOAuthEnabled,
    showGoogleOAuthSection,
  }
}
