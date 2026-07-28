/**
 * Guest middleware — redirects authenticated users away from guest-only pages.
 *
 * Applied via `definePageMeta({ middleware: 'guest' })`.
 *
 *   - `authenticated` — redirect to `/dashboard`
 *   - `loading`       — allow render (auth module handles the spinner)
 *   - `unauthenticated` — proceed normally
 */
export default defineNuxtRouteMiddleware(() => {
  const { status } = useAuth()

  if (status.value === 'authenticated') {
    return navigateTo('/dashboard')
  }

  // loading / unauthenticated: let the page render
})
