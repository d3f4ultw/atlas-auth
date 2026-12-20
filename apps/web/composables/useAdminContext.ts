import type { MaybeRefOrGetter } from 'vue'
import type { AdminOperationAction, AdminReads, PageQuery } from '~/utils/admin-read'

export function useAdminContext() {
  const admin = useNuxtApp().$admin
  return {
    context: readonly(admin.context),
    revalidationPending: readonly(admin.revalidationPending),
    revalidationInterrupted: readonly(admin.revalidationInterrupted),
    markRevalidationInterrupted: admin.markRevalidationInterrupted,
    clearRevalidationInterrupted: admin.clearRevalidationInterrupted,
    invalidate: admin.clear,
  }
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
  let requestKey: string | undefined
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
    const currentRequestKey = JSON.stringify([context.actor_user_id, kind, id, query])
    requestKey = currentRequestKey
    pending.value = true
    try {
      let request = admin.requests.get(currentRequestKey)
      if (!request) {
        request = admin.read(kind, id, query, signal)
        admin.requests.set(currentRequestKey, request)
        const release = () => {
          if (admin.requests.get(currentRequestKey) === request) admin.requests.delete(currentRequestKey)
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
  watch(admin.context, (next, previous) => {
    if (next && (!previous || previous.actor_user_id !== next.actor_user_id)
      && ownerRoute === admin.admittedRoute.value) void refresh()
  })
  const unregisterRead = admin.registerRead((impact?: { action: AdminOperationAction, targetId: string }, phase?: 'evict' | 'refresh') => {
    const [id, query] = args.value
    const targetMatches = Boolean(impact && id === impact.targetId)
    const accountChange = impact && ['change_role', 'suspend_account', 'disable_account', 'reactivate_account'].includes(impact.action)
    const emailChange = impact && ['send_password_recovery_email', 'resend_email_verification'].includes(impact.action)
    const matches = !impact
      || (kind === 'users' && Boolean(accountChange))
      || (kind === 'audit' && (!(query as PageQuery & { target_user_id?: string }).target_user_id
        || (query as PageQuery & { target_user_id?: string }).target_user_id === impact.targetId))
      || (kind === 'user' && targetMatches && Boolean(accountChange || emailChange || impact.action === 'revoke_session'))
      || (kind === 'sessions' && targetMatches && Boolean(impact.action === 'suspend_account'
        || impact.action === 'disable_account' || impact.action === 'reactivate_account'
        || impact.action === 'revoke_session'))
      || (kind === 'manageableSessions' && targetMatches && impact.action === 'revoke_session')
    if (!matches) return undefined
    if (phase === 'evict') {
      if (requestKey) admin.requests.delete(requestKey)
      return true
    }
    invalidate()
    return refresh()
  })
  onScopeDispose(unregisterRead)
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
export function useAdminManageableSessions(id: Input<string>, query: Input<PageQuery> = {}) {
  return useAdminRead('manageableSessions', id, query)
}
export function useAdminAudit(query: Input<PageQuery & { target_user_id?: string }> = {}) {
  return useAdminRead('audit', '', query)
}
