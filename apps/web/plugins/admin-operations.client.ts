import { createAdminOperationReconciliation, isAdminSessionContinuity } from '~/utils/admin-operation-reconciliation'
import { clearAccountState, reloadForAccountChange } from '~/utils/reload-for-account-change'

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
    let actor: string | undefined
    let continuity: string | undefined
    watch(
      () => [status.value, data.value?.user?.id, data.value?.adminSessionContinuity, app.$admin.context.value?.actor_user_id] as const,
      ([authStatus, identity, observedContinuity, admitted]) => {
        if (authStatus === 'unauthenticated') {
          const hadAccount = actor !== undefined
          actor = undefined
          continuity = undefined
          operations.clearSession()
          if (hadAccount) app.runWithContext(clearAccountState)
        } else if (authStatus === 'authenticated' && identity) {
          const sessionContinuity = isAdminSessionContinuity(observedContinuity) ? observedContinuity : undefined
          const actorChanged = actor !== undefined && identity !== actor
          const replaced = actorChanged
            || (continuity && sessionContinuity && continuity !== sessionContinuity)
          actor = identity
          continuity = sessionContinuity ?? (replaced ? undefined : continuity)
          if (actorChanged) {
            app.runWithContext(reloadForAccountChange)
            return
          }
          operations.setSessionContinuity(sessionContinuity)
          if (replaced) {
            void app.$admin.revalidateSession(identity)
          } else if (sessionContinuity && admitted === identity) {
            void operations.reconcile()
          }
        } else {
          operations.setSessionContinuity(undefined)
        }
      },
      { immediate: true, flush: 'sync' },
    )
  })

  return { provide: { adminOperations: operations } }
})
