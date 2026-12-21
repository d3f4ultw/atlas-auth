import { loginReturnLocation } from '~/utils/post-auth-route'

export default defineNuxtRouteMiddleware(async (to) => {
  const app = useNuxtApp()
  if (import.meta.client && app.isHydrating && app.payload.serverRendered && app.$admin.context.value && app.$admin.admittedRoute.value === to.path) return
  const status = await app.$admin.authorize(to.path)
  if (status === 200) return
  if (!status) return abortNavigation()
  if (status === 'guest') return navigateTo(loginReturnLocation(to.path), { replace: true })
  if (status === 401) {
    if (import.meta.client) await app.runWithContext(app.$admin.handleSessionLoss)
    return navigateTo(loginReturnLocation(to.path), { replace: true })
  }
  throw createError({ statusCode: status, fatal: true })
})
