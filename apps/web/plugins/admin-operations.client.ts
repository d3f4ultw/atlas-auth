import { createAdminOperationReconciliation, isAdminSessionContinuity } from '~/utils/admin-operation-reconciliation'
import { clearAccountState, reloadForAccountChange } from '~/utils/reload-for-account-change'

export default defineNuxtPlugin((app) => {
  const { status, data } = useAuth()
  const router = useRouter()
  const { handleSessionLoss } = useAuthSessionLoss()
  let registrationChannel: BroadcastChannel | undefined
  const operations = createAdminOperationReconciliation({
    storage: {
      getItem: key => window.sessionStorage.getItem(key),
      setItem: (key, value) => window.sessionStorage.setItem(key, value),
      removeItem: key => window.sessionStorage.removeItem(key),
    },
    fetchStatus: (operationId, version, signal) => $fetch('/api/bff/admin/operations/' + operationId, {
      method: 'GET', query: version === 2 ? { version: 2 } : undefined,
      signal, cache: 'no-store', retry: 0, timeout: 15_000,
    }),
    async fetchDiscovery(cursor, signal) {
      const query = {
        version: 2,
        limit: 50,
        ...(cursor ? { after_registered_at: cursor.registered_at, after_operation_id: cursor.operation_id } : {}),
      }
      const request = { method: 'GET', signal, cache: 'no-store', retry: 0, timeout: 15_000 } as const
      try {
        return await $fetch('/api/bff/admin/operations', { ...request, query: { ...query, view: 'recovery' } })
      } catch (error) {
        // A rolling deployment may still use the original v2 collection
        if ((error as { statusCode?: number } | null)?.statusCode !== 400 || signal.aborted) throw error
        return $fetch('/api/bff/admin/operations', { ...request, query })
      }
    },
    fetchHistory: (cursor, signal) => $fetch('/api/bff/admin/operations', {
      method: 'GET',
      query: {
        version: 2,
        limit: 10,
        ...(cursor ? { after_registered_at: cursor.registered_at, after_operation_id: cursor.operation_id } : {}),
      },
      signal, cache: 'no-store', retry: 0, timeout: 15_000,
    }),
    probeUnlistedStatus: true,
    notifyRegistrationChange() {
      registrationChannel?.postMessage('ledger-changed')
    },
    resolveStatus: (operationId, signal) => $fetch(`/api/bff/admin/operations/${operationId}/resolve`, {
      method: 'POST', query: { version: 2 }, signal, cache: 'no-store', retry: 0, timeout: 15_000,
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
    let previousScope: string | undefined
    let refreshTimer: ReturnType<typeof setTimeout> | undefined
    function scheduleLedgerRefresh() {
      if (refreshTimer !== undefined) return
      refreshTimer = setTimeout(() => {
        refreshTimer = undefined
        if (status.value !== 'authenticated' || !isAdminSessionContinuity(data.value?.adminSessionContinuity)
          || app.$admin.context.value?.actor_user_id !== data.value?.user?.id
          || app.$admin.admittedRoute.value !== router.currentRoute.value.path) return
        void operations.discover(true).then(() => operations.refreshUnresolved(true))
      }, 200)
    }
    try {
      if (typeof BroadcastChannel !== 'undefined') {
        registrationChannel = new BroadcastChannel('atlas-admin-operation-ledger')
        registrationChannel.onmessage = event => {
          if (event.data === 'ledger-changed') scheduleLedgerRefresh()
        }
      }
    } catch {
      // Focus and owned recovery still work when cross-tab notifications are unavailable
    }
    window.addEventListener('focus', scheduleLedgerRefresh)
    app.vueApp.onUnmount(() => {
      registrationChannel?.close()
      registrationChannel = undefined
      window.removeEventListener('focus', scheduleLedgerRefresh)
      if (refreshTimer !== undefined) clearTimeout(refreshTimer)
    })
    watch(
      () => [
        status.value,
        data.value?.user?.id,
        data.value?.adminSessionContinuity,
        app.$admin.context.value?.actor_user_id,
        app.$admin.generation.value,
        app.$admin.admittedRoute.value,
        router.currentRoute.value.fullPath,
      ] as const,
      ([authStatus, identity, observedContinuity, admitted]) => {
        const admittedCurrentRoute = Boolean(identity
          && app.$admin.context.value?.actor_user_id === identity
          && app.$admin.admittedRoute.value === router.currentRoute.value.path)
        const routeScope = admittedCurrentRoute ? JSON.stringify([
          app.$admin.generation.value,
          app.$admin.admittedRoute.value,
          router.currentRoute.value.fullPath,
          app.$admin.context.value?.actor_user_id,
        ]) : undefined
        const changedScope = routeScope !== previousScope
        previousScope = routeScope
        operations.setAuthorityScope(routeScope)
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
          } else if (sessionContinuity && admitted === identity && routeScope) {
            void operations.discover(changedScope).then(() => operations.refreshUnresolved())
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
