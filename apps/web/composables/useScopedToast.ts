/**
 * Keeps page-local feedback from leaking into the next route through Nuxt UI's
 * global toast state.
 */
interface ScopedToastOptions {
  readonly cleanupOnUnmount?: boolean
}

export function useScopedToast(scope: string, options: ScopedToastOptions = {}) {
  const toast = useToast()
  const toastClass = `page-toast--${scope}`

  function clearScopedToasts() {
    for (const existingToast of toast.toasts.value) {
      if (typeof existingToast.class === 'string' && existingToast.class.includes(toastClass)) {
        toast.remove(existingToast.id)
      }
    }
  }

  if (options.cleanupOnUnmount !== false) {
    onBeforeUnmount(clearScopedToasts)
  }

  return {
    toast,
    toastClass,
    clearScopedToasts,
  }
}
