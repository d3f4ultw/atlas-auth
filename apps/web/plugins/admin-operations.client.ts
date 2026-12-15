import { createAdminOperationReconciliation } from '~/utils/admin-operation-reconciliation'

export default defineNuxtPlugin((app) => {
  const { status, data } = useAuth()
  const { handleSessionLoss } = useAuthSessionLoss()
  const operations = createAdminOperationReconciliation({
    storage: {
      getItem: key => window.sessionStorage.getItem(key),
      setItem: (key, value) => window.sessionStorage.setItem(key, value),
      removeItem: key => window.sessionStorage.removeItem(key),
    },
    fetchStatus: (operationId, signal) => $fetch('/api/bff/admin/operations/' + operationId, {
      method: 'GET', signal, cache: 'no-store', retry: 0, timeout: 15_000,
    }),
    invalidate: impact => { void app.$admin.invalidateOperation(impact) },
    async onSessionLoss() {
      app.$admin.clear()
      await app.runWithContext(handleSessionLoss)
    },
    readFailure(error) {
      const status = (error as { statusCode?: number } | null)?.statusCode
      return { code: getBffErrorCode(error), status }
    },
  })

  app.hook('app:mounted', () => {
    operations.restore()
    let actor: string | undefined
    watch(
      () => [status.value, data.value?.user?.id, app.$admin.context.value?.actor_user_id] as const,
      ([authStatus, identity, admitted]) => {
        if (authStatus === 'unauthenticated' || (identity && actor && identity !== actor)) {
          operations.clearSession()
        } else if (authStatus === 'authenticated' && admitted && admitted === identity) {
          void operations.reconcile()
        }
        if (identity) actor = identity
      },
      { immediate: true, flush: 'sync' },
    )
  })

  return { provide: { adminOperations: operations } }
})
