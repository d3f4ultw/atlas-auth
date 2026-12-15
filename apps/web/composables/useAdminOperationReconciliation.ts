export function useAdminOperationReconciliation() {
  return import.meta.client ? useNuxtApp().$adminOperations : null
}
