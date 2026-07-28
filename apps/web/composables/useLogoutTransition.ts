/**
 * Keeps the sign-out transition mounted across layout changes.
 * Any future logout entry point can use this shared state.
 */
export function useLogoutTransition() {
  const isSigningOut = useState<boolean>('logout-transition-active', () => false)

  function startSigningOut(): void {
    isSigningOut.value = true
  }

  function finishSigningOut(): void {
    isSigningOut.value = false
  }

  return {
    isSigningOut,
    startSigningOut,
    finishSigningOut,
  }
}
