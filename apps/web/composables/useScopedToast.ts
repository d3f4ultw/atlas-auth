/**
 * Keeps page-local feedback from leaking into the next route through Nuxt UI's
 * global toast state.
 */
export function useScopedToast(scope: string) {
  const toast = useToast()
  const toastClass = `page-toast--${scope}`

  function clearScopedToasts() {
    for (const existingToast of toast.toasts.value) {
      if (typeof existingToast.class === 'string' && existingToast.class.includes(toastClass)) {
        toast.remove(existingToast.id)
      }
    }
  }

  onBeforeUnmount(clearScopedToasts)

  return {
    toast,
    toastClass,
    clearScopedToasts,
  }
}
