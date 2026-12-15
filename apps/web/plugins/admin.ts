import { createAdminReader, type AdminContext } from '~/utils/admin-read'

export default defineNuxtPlugin((app) => {
  const router = useRouter()
  const { handleSessionLoss } = useAuthSessionLoss()
  const context = useState<AdminContext | null>('admin-context', () => null)
  const admittedRoute = useState<string | null>('admin-route', () => null)
  const read = createAdminReader()
  const generation = ref(0)
  const requests = new Map<string, Promise<unknown>>()
  let controller = new AbortController()
  let actor = context.value?.actor_user_id
  let navigationAuthorization: symbol | undefined

  function clear() {
    generation.value++
    controller.abort()
    controller = new AbortController()
    admittedRoute.value = null
    context.value = null
    requests.clear()
    app.runWithContext(() => clearNuxtState(key => key.startsWith('admin-read:')))
  }

  async function authorize(path: string): Promise<0 | 200 | 401 | 403 | 503 | 'guest'> {
    clear()
    const { signal } = controller
    try {
      const result = await read('context', '', {}, signal)
      if (signal.aborted) return 0
      if (!result?.capabilities?.includes('access_administrative_panel')) return 403
      if (import.meta.client && actor && actor !== result.actor_user_id) {
        // Discard the previous identity's ordinary shell as well as administrative state
        window.location.reload()
        return 0
      }
      actor = result.actor_user_id
      admittedRoute.value = path
      context.value = result
      return 200
    } catch (error) {
      if (signal.aborted) return 0
      const status = (error as { statusCode?: number }).statusCode
      if (status === 401 && !isConfirmedSessionLoss(error)) return 'guest'
      return status === 401 || status === 403 ? status : 503
    }
  }

  async function authorizeNavigation(path: string) {
    const attempt = Symbol()
    navigationAuthorization = attempt
    try {
      return await authorize(path)
    } finally {
      if (navigationAuthorization === attempt) navigationAuthorization = undefined
    }
  }

  if (import.meta.client) {
    const isAdmin = () => [router.currentRoute.value.meta.middleware].flat().includes('admin')
    let recoveryPending = false
    router.beforeEach(to => {
      if (![to.meta.middleware].flat().includes('admin')) clear()
    })
    let verifying: AbortSignal | undefined
    async function verify() {
      if (navigationAuthorization || (verifying && !verifying.aborted) || !isAdmin() || document.hidden) return
      if (app.isHydrating) {
        recoveryPending = true
        return
      }
      const path = router.currentRoute.value.path
      if (admittedRoute.value && admittedRoute.value !== path) return
      const result = authorize(path)
      const active = controller.signal
      verifying = active
      const status = await result
      if (active.aborted) return
      verifying = undefined
      if (status === 401) return app.runWithContext(handleSessionLoss)
      if (status && status !== 200) {
        await app.runWithContext(() => navigateTo(status === 'guest' ? '/login' : '/', { replace: true }))
      }
    }
    window.addEventListener('pagehide', () => { if (isAdmin()) clear() })
    window.addEventListener('pageshow', event => { if (event.persisted) void verify() })
    window.addEventListener('focus', verify)
    document.addEventListener('visibilitychange', () => {
      if (document.hidden && isAdmin()) clear()
      else void verify()
    })
    app.hook('app:suspense:resolve', () => {
      if (recoveryPending) {
        recoveryPending = false
        void verify()
      }
    })
  }

  return { provide: { admin: { context, admittedRoute, generation, requests, read, clear, authorize: authorizeNavigation,
    handleSessionLoss, signal: () => controller.signal } } }
})
