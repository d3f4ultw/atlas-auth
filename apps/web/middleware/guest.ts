/**
 * Guest middleware — redirects authenticated users away from guest-only pages.
 *
 * Applied via `definePageMeta({ middleware: 'guest' })`.
 *
 *   - `authenticated` — redirect to the configured post-auth route
 *   - `loading`       — allow render (auth module handles the spinner)
 *   - `unauthenticated` — proceed normally
 */
import { resolvePostAuthRoute } from '~/utils/post-auth-route'

export default defineNuxtRouteMiddleware(() => {
  const { status } = useAuth()

  if (status.value === 'authenticated') {
    const runtimeConfig = useRuntimeConfig()
    return navigateTo(resolvePostAuthRoute(runtimeConfig.public.postAuthRoute))
  }

  // loading / unauthenticated: let the page render
})
