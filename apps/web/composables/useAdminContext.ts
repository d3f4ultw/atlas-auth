import type { MaybeRefOrGetter } from 'vue'
import type { AdminReads, PageQuery } from '~/utils/admin-read'

export function useAdminContext() {
  const admin = useNuxtApp().$admin
  return { context: readonly(admin.context), invalidate: admin.clear }
}

type Input<T> = MaybeRefOrGetter<T>
type Resource = Exclude<keyof AdminReads, 'context'>
type Snapshot<T> = { data: T | null, error: number | null }

function useAdminRead<K extends Resource>(kind: K, target: Input<string>, params: Input<PageQuery>) {
  const app = useNuxtApp()
  const admin = app.$admin
  const ownerRoute = admin.admittedRoute.value
  const { handleSessionLoss } = useAuthSessionLoss()
  // Vue IDs are stable through hydration and keep personal search terms out of payload keys
  const key = 'admin-read:' + kind + ':' + useId()
  const snapshot = useState<Snapshot<AdminReads[K]> | null>(key, () => null)
  const pending = ref(false)
  let sequence = 0
  function invalidate() {
    sequence++
    snapshot.value = null
    pending.value = false
  }
  watch(admin.generation, invalidate, { flush: 'sync' })
  onScopeDispose(() => {
    if (import.meta.client) invalidate()
  })

  const args = computed(() => [toValue(target), { ...toValue(params) }] as const)
  async function refresh() {
    invalidate()
    const context = admin.context.value
    if (!context || ownerRoute !== admin.admittedRoute.value) return
    const current = sequence
    const signal = admin.signal()
    const [id, query] = args.value
    const requestKey = JSON.stringify([context.actor_user_id, kind, id, query])
    pending.value = true
    try {
      let request = admin.requests.get(requestKey)
      if (!request) {
        request = admin.read(kind, id, query, signal)
        admin.requests.set(requestKey, request)
        const release = () => {
          if (admin.requests.get(requestKey) === request) admin.requests.delete(requestKey)
        }
        void request.then(release, release)
      }
      const result = await request as AdminReads[K]
      if (current !== sequence || signal.aborted) return
      snapshot.value = { data: result, error: null }
    } catch (error) {
      if (current !== sequence || signal.aborted) return
      const status = (error as { statusCode?: number }).statusCode ?? 503
      if (status === 401 || status === 403) {
        admin.clear()
        if (import.meta.client && isConfirmedSessionLoss(error)) {
          await app.runWithContext(handleSessionLoss)
        } else if (import.meta.client) {
          await app.runWithContext(() => navigateTo(status === 401 ? '/login' : '/', { replace: true }))
        } else {
          throw createError({ statusCode: status })
        }
        return
      }
      snapshot.value = { data: null, error: status }
    } finally {
      if (current === sequence) pending.value = false
    }
  }

  watch(args, refresh, { flush: 'sync' })
  watch(admin.context, next => {
    if (next && ownerRoute === admin.admittedRoute.value) void refresh()
  })
  const ready = import.meta.client && app.isHydrating && snapshot.value && admin.context.value
    ? Promise.resolve() : refresh()
  return {
    data: computed(() => snapshot.value?.data ?? null),
    error: computed(() => snapshot.value?.error ?? null),
    ready, refresh, pending: readonly(pending),
  }
}

export function useAdminUsers(query: Input<PageQuery & { search?: string }> = {}) {
  return useAdminRead('users', '', query)
}
export function useAdminUser(id: Input<string>) {
  return useAdminRead('user', id, {})
}
export function useAdminSessions(id: Input<string>, query: Input<PageQuery> = {}) {
  return useAdminRead('sessions', id, query)
}
export function useAdminAudit(query: Input<PageQuery & { target_user_id?: string }> = {}) {
  return useAdminRead('audit', '', query)
}
