import { loginReturnLocation } from '~/utils/post-auth-route'

import { clearTwoFactorStatus } from '~/composables/useSecurity'

/**
 * Auth middleware — protects routes that require an authenticated session.
 *
 * Applied via `definePageMeta({ middleware: 'auth' })`.
 *
 * This middleware only checks the coarse Sidebase status. The actual BFF
 * session verification is split across two layers:
 *
 *   - `layouts/default.vue` performs the SSR / first-mount `useFetch`
 *     against `/api/bff/auth/me` because calling `useFetch` from inside
 *     a route middleware deadlocks/loops during SSR when the session is
 *     expired. The layout is a normal component context, which is SSR-safe.
 *
 *   - `plugins/auth-refresh.client.ts` re-verifies on every subsequent
 *     SPA navigation to a route with `middleware: 'auth'`. The layout is
 *     persistent and its `setup()` only runs once, so without the plugin
 *     the 15-minute access token is never refreshed between sidebar
 *     navigations and the next downstream API call logs the user out.
 *
 * Status values from Sidebase `useAuth()`:
 *   - `unauthenticated` — redirect to `/login` immediately.
 *   - `authenticated` / `loading` — let the layout/plugin verify the session.
 */
export default defineNuxtRouteMiddleware((to) => {
  const { status } = useAuth()

  if (status.value === 'unauthenticated') {
    clearTwoFactorStatus()
    return navigateTo(loginReturnLocation(to.path))
  }

  // authenticated / loading: the layout performs the real verification.
})
