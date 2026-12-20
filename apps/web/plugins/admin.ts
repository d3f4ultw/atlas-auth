import { createAdminReader, type AdminContext, type AdminOperationAction } from '~/utils/admin-read'
import { canAccessAdminSection, getAdminSection } from '~/utils/admin-sections'
import { reloadForAccountChange } from '~/utils/reload-for-account-change'

export default defineNuxtPlugin((app) => {
  const router = useRouter()
  const { handleSessionLoss } = useAuthSessionLoss()
  const context = useState<AdminContext | null>('admin-context', () => null)
  const admittedRoute = useState<string | null>('admin-route', () => null)
  const revalidationPending = useState('admin-revalidation-pending', () => false)
  const revalidationInterrupted = useState('admin-revalidation-interrupted', () => false)
  const read = createAdminReader()
  const generation = ref(0)
  const requests = new Map<string, Promise<unknown>>()
  type ReadInvalidator = (impact: { action: AdminOperationAction, targetId: string } | undefined,
    phase: 'evict' | 'refresh') => boolean | Promise<void> | undefined
  const activeReads = new Set<ReadInvalidator>()
  let controller = new AbortController()
  let actor = context.value?.actor_user_id
  let navigationAuthorization: symbol | undefined
  let verificationAttempt: symbol | undefined
  let operationContextCheck: Promise<void> = Promise.resolve()

  function clearState(preserveRevalidationPending = false) {
    if (!preserveRevalidationPending) {
      verificationAttempt = undefined
      revalidationPending.value = false
    }
    generation.value++
    controller.abort()
    controller = new AbortController()
    admittedRoute.value = null
    context.value = null
    requests.clear()
    app.runWithContext(() => clearNuxtState(key => key.startsWith('admin-read:')))
  }

  function clear() {
    clearState()
  }

  function markRevalidationInterrupted() {
    revalidationInterrupted.value = true
  }

  function clearRevalidationInterrupted() {
    revalidationInterrupted.value = false
  }

  function invalidateOperation(impact?: { action: AdminOperationAction, targetId: string }) {
    const admitted = context.value
    const route = admittedRoute.value
    const activeController = controller
    const task = operationContextCheck.then(async () => {
      if (!admitted || !route || admitted.actor_user_id !== actor || controller !== activeController) return
      const { signal } = activeController
      if (signal.aborted || context.value?.actor_user_id !== admitted.actor_user_id || admittedRoute.value !== route) return
      try {
        const fresh = await read('context', '', {}, signal)
        if (signal.aborted || controller !== activeController
          || context.value?.actor_user_id !== admitted.actor_user_id || admittedRoute.value !== route) return
        if (!fresh?.capabilities?.includes('access_administrative_panel')) {
          clear()
          await app.runWithContext(() => navigateTo('/', { replace: true }))
          return
        }
        const capabilities = (value: AdminContext) => [...value.capabilities].sort()
        const authorityChanged = fresh.actor_user_id !== admitted.actor_user_id
          || fresh.assigned_role !== admitted.assigned_role
          || fresh.effective_role !== admitted.effective_role
          || fresh.account_eligible !== admitted.account_eligible
          || fresh.session_assurance !== admitted.session_assurance
          || JSON.stringify(capabilities(fresh)) !== JSON.stringify(capabilities(admitted))
        if (authorityChanged) {
          clear()
          await app.runWithContext(() => navigateTo('/', { replace: true }))
          return
        }
        context.value = fresh
      } catch (error) {
        if (signal.aborted || controller !== activeController) return
        const status = (error as { statusCode?: number }).statusCode
        clear()
        if (status === 401 && isConfirmedSessionLoss(error)) {
          await app.runWithContext(handleSessionLoss)
        } else if (import.meta.client) {
          await app.runWithContext(() => navigateTo(status === 401 ? '/login' : '/', { replace: true }))
        }
        return
      }
      const selected = [...activeReads].filter(invalidate => invalidate(impact, 'evict') === true)
      await Promise.all(selected.map(invalidate => invalidate(impact, 'refresh')))
    })
    operationContextCheck = task.catch(() => {})
    return task
  }

  function registerRead(invalidate: ReadInvalidator) {
    activeReads.add(invalidate)
    return () => activeReads.delete(invalidate)
  }

  async function authorize(path: string, expectedActor?: string, preserveRevalidationPending = false): Promise<0 | 200 | 401 | 403 | 503 | 'guest'> {
    clearState(preserveRevalidationPending)
    const { signal } = controller
    try {
      const result = await read('context', '', {}, signal)
      if (signal.aborted) return 0
      if (!result?.capabilities?.includes('access_administrative_panel')) return 403
      if (import.meta.client && actor && actor !== result.actor_user_id) {
        // Discard the previous identity's ordinary shell as well as administrative state
        app.runWithContext(reloadForAccountChange)
        return 0
      }
      if (expectedActor && result.actor_user_id !== expectedActor) return 403
      const section = getAdminSection(router.resolve(path).meta)
      if (section && !canAccessAdminSection(result, section)) return 403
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

  async function authorizeNavigation(path: string, expectedActor?: string) {
    const attempt = Symbol()
    navigationAuthorization = attempt
    try {
      return await authorize(path, expectedActor)
    } finally {
      if (navigationAuthorization === attempt) navigationAuthorization = undefined
    }
  }

  const isAdmin = () => [router.currentRoute.value.meta.middleware].flat().includes('admin')

  async function revalidateSession(expectedActor: string): Promise<void> {
    if (!isAdmin()) {
      clear()
      return
    }
    const authorization = authorizeNavigation(router.currentRoute.value.path, expectedActor)
    const { signal } = controller
    const status = await authorization
    if (signal.aborted || status === 0 || status === 200) return
    if (status === 401) {
      await app.runWithContext(handleSessionLoss)
    } else {
      await app.runWithContext(() => navigateTo(status === 'guest' ? '/login' : '/', { replace: true }))
    }
  }

  if (import.meta.client) {
    let recoveryPending = false
    router.beforeEach(to => {
      if (to.path !== router.currentRoute.value.path) clearRevalidationInterrupted()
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
      const attempt = Symbol()
      verificationAttempt = attempt
      revalidationPending.value = true
      const result = authorize(path, undefined, true)
      const active = controller.signal
      verifying = active
      try {
        const status = await result
        if (active.aborted) return
        if (verifying === active) verifying = undefined
        if (status === 401) return app.runWithContext(handleSessionLoss)
        if (status && status !== 200) {
          await app.runWithContext(() => navigateTo(status === 'guest' ? '/login' : '/', { replace: true }))
        }
      } finally {
        if (verificationAttempt === attempt) {
          verificationAttempt = undefined
          revalidationPending.value = false
        }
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

  return { provide: { admin: { context, admittedRoute, revalidationPending, generation,
    requests, read, clear, authorize: authorizeNavigation,
    revalidationInterrupted, markRevalidationInterrupted, clearRevalidationInterrupted,
    handleSessionLoss, signal: () => controller.signal, invalidateOperation, registerRead, revalidateSession } } }
})
