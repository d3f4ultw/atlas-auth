/**
 * Client-side protected-route verification (non-blocking).
 *
 * `layouts/default.vue` runs its `useFetch('/api/bff/auth/me')` only once
 * per layout lifecycle. SPA navigations between protected pages (sidebar
 * clicks) reuse the same layout, so the 15-minute access token is never
 * refreshed and the user is logged out the next time a downstream API
 * call hits AuthServer.
 *
 * This plugin closes that gap. On every client-side navigation to a route
 * whose `definePageMeta({ middleware: 'auth' })` is set, it calls the
 * BFF `GET /api/bff/auth/me` directly with `$fetch`. The BFF already
 * implements the silent refresh flow (detect `ACCESS_TOKEN_EXPIRED`,
 * rotate via AuthServer `/auth/refresh`, re-issue the encrypted
 * `next-auth.session-token` cookie), so this client-side guard is purely
 * a trigger.
 *
 * Non-blocking navigation:
 *   The previous implementation `await`-ed `verifySession()` inside
 *   `router.beforeEach`, which forced Vue Router to hold the navigation
 *   open for the entire BFF→AuthServer round-trip (~30–80ms locally,
 *   ~200–600ms in the cloud; up to ~1.2s on an expired-token refresh).
 *   The sidebar's `ULink` active class is driven by `route.path`, so
 *   the user saw zero visual feedback until the fetch completed.
 *
 *   The guard is now synchronous: it kicks off `verifySession()` as a
 *   background microtask and returns immediately, so Vue Router
 *   resolves the navigation right away and the sidebar active state
 *   updates on click. If the background check later returns
 *   `{ authenticated: false }`, the plugin refreshes Sidebase state
 *   and redirects to `/login`. If it returns `{ authenticated: true }`
 *   or a network error, the user stays on the page. The route's own
 *   `middleware: 'auth'` short-circuits navigation when
 *   `useAuth().status === 'unauthenticated'`, so a genuinely stale
 *   session never renders a protected page — the background `/me`
 *   check is insurance against the rare case where the Sidebase
 *   client state is stale (e.g. revocation in another tab).
 *
 * Behaviour:
 *   - target route has `auth` middleware  → kick off background
 *                                           `verifySession()`
 *   - background result `{ authenticated: false }`
 *                                        → clear local Sidebase state
 *                                           via `useAuth().refresh()`
 *                                           and redirect to `/login`
 *   - background result `{ authenticated: true }`
 *                                        → do nothing
 *   - background result `null` (network/upstream error)
 *                                        → do nothing (do NOT logout
 *                                           on transient errors)
 *   - target route has no `auth` middleware (e.g. `/login`, `/register`)
 *                                          → no-op
 *
 * `$fetch` (not `useFetch`) is intentional: `useFetch` participates in
 * Nuxt's payload cache, which would short-circuit subsequent navigations
 * with stale verification data. `$fetch` always hits the network.
 *
 * Concurrent-navigation lock: rapid sidebar clicks fire several
 * `router.beforeEach` guards in succession. Without deduplication, each
 * guard would issue its own `$fetch('/api/bff/auth/me')` request. The
 * first one to hit the expired access token would call AuthServer
 * `/auth/refresh` and rotate the refresh token. The second concurrent
 * request, racing against the first, would arrive at AuthServer with
 * the just-**revoked** refresh token and trip `REFRESH_REUSE_DETECTED`
 * — the server would treat it as a stolen-token signal and clear the
 * cookie, forcing a false logout. The module-level `inFlightVerify`
 * promise makes every concurrent guard share a single in-flight
 * `/api/bff/auth/me` call. The lock is released in `finally`, so the
 * next navigation after the burst starts a fresh request. Because the
 * guard returns synchronously, this lock is now reached for every
 * concurrent click in the burst (it is no longer "released" by the
 * first guard completing) — exactly the dedup behaviour we want.
 *
 * `.client.ts` ensures this plugin only ships in the browser bundle.
 */

import { clearAuthMe } from '~/composables/useAuthMe'
import { clearPreferences } from '~/composables/usePreferences'
import { clearProfile } from '~/composables/useProfile'

interface MeResponse {
  user?: unknown
  authenticated?: boolean
}

type VerifyResult = { authenticated: true } | { authenticated: false }

// Module-level so it survives HMR and is shared across every
// `beforeEach` invocation. Resets to `null` once the burst resolves.
let inFlightVerify: Promise<VerifyResult | null> | null = null

async function verifySession(): Promise<VerifyResult | null> {
  if (inFlightVerify) return inFlightVerify

  inFlightVerify = (async () => {
    try {
      const data = await $fetch<MeResponse>('/api/bff/auth/me', {
        credentials: 'same-origin',
      })
      return data?.authenticated === false
        ? { authenticated: false }
        : { authenticated: true }
    }
    catch {
      return null
    }
    finally {
      // Release the lock so the NEXT navigation burst gets a fresh
      // request instead of a stale shared result.
      inFlightVerify = null
    }
  })()

  return inFlightVerify
}

export default defineNuxtPlugin(() => {
  const router = useRouter()
  const { refresh: refreshAuthState } = useAuth()

  async function handleVerifyResult(result: VerifyResult | null): Promise<void> {
    if (result === null) return
    if (result.authenticated === true) return

    // Session confirmed invalid — clear local state and redirect.
    clearAuthMe()
    clearPreferences()
    clearProfile()
    try {
      await refreshAuthState()
    } catch {
      // BFF has already cleared the cookie server-side.
    }
    try {
      await navigateTo('/login')
    } catch {
      // A concurrent navigation may reject the navigateTo call.
    }
  }

  router.beforeEach((to) => {
    // Skip guest-only and public routes.
    const middleware = to.meta.middleware
    const list = Array.isArray(middleware) ? middleware : [middleware]
    if (!list.includes('auth')) return

    // Background verification — do NOT await. Returning synchronously
    // (no `async`, no top-level `await`) tells Vue Router to resolve
    // the navigation immediately, so the sidebar's `ULink` active
    // class updates on click instead of after the BFF round-trip.
    verifySession()
      .then(handleVerifyResult)
      .catch(() => {
        // Defensive: `verifySession()` never throws (its internal
        // try/catch returns `null` on any error), but guard against
        // unexpected rejections so they never surface as unhandled
        // promise rejections.
      })
  })

  // ── Proactive 10‑minute refresh timer ─────────────────────────
  //
  // The access token lives 15 minutes. A user who stays on the same
  // page without navigating (Dashboard, idle on Settings, watching
  // a long-form page) would otherwise have an expired token the
  // moment they click an AuthServer‑backed action. This timer ticks
  // every 10 minutes and calls `verifySession()`, which goes through
  // the BFF `/me` → silent refresh path. The `inFlightVerify` lock
  // deduplicates concurrent calls (including any navigation guard
  // that fires in the same tick).
  //
  const PROACTIVE_INTERVAL_MS = 10 * 60 * 1000

  let refreshTimer: ReturnType<typeof setInterval> | undefined

  function startProactiveTimer(): void {
    if (refreshTimer) return
    refreshTimer = setInterval(() => {
      const currentRoute = router.currentRoute.value
      const mw = currentRoute.meta.middleware
      const mwList = Array.isArray(mw) ? mw : [mw]
      if (!mwList.includes('auth')) return

      verifySession().then(handleVerifyResult).catch(() => {})
    }, PROACTIVE_INTERVAL_MS)
  }

  function stopProactiveTimer(): void {
    if (refreshTimer) {
      clearInterval(refreshTimer)
      refreshTimer = undefined
    }
  }

  router.afterEach((to) => {
    const mw = to.meta.middleware
    const mwList = Array.isArray(mw) ? mw : [mw]
    if (mwList.includes('auth')) {
      startProactiveTimer()
    } else {
      stopProactiveTimer()
    }
  })

  // Start immediately if already on a protected route (SSR hydration).
  const initialRoute = router.currentRoute.value
  const initialMw = initialRoute.meta.middleware
  const initialMwList = Array.isArray(initialMw) ? initialMw : [initialMw]
  if (initialMwList.includes('auth')) {
    startProactiveTimer()
  }
})
