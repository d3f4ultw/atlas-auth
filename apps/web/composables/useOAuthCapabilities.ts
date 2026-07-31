/**
 * Shared OAuth-capabilities source of truth for login and register pages.
 *
 * Fetched client‑side only (`server: false`) because the SSR in‑process
 * handler path cannot construct a valid client IP for the upstream
 * AuthServer, which causes `callAuthServer` to fail closed and return
 * `{ google_oauth_enabled: false }` even when the real endpoint returns
 * `true`.  The browser request travels through the full Cloudflare → nginx
 * → Nuxt path and succeeds reliably.
 *
 * Both pages share a single explicit stable key so that navigating between
 * them does not issue a duplicate request.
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
    server: false,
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
