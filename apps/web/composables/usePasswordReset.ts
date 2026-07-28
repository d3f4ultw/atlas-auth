/**
 * Browser-safe password-reset helpers.
 *
 * All operations are proxied through the Nuxt BFF routes under
 * `/api/bff/auth/password-reset/*`. The reset flow is a three-stage,
 * in-memory process (email → code → password); no reset state is ever
 * persisted to URLs, cookies, or storage by the client.
 */

type PasswordResetRequestResponse = {
  status: 'ok'
  cooldownSeconds: number
  maxRequestsPerCycle: number
  lockSeconds: number
}

export function usePasswordReset() {
  async function requestReset(email: string): Promise<PasswordResetRequestResponse> {
    return $fetch<PasswordResetRequestResponse>('/api/bff/auth/password-reset/request', {
      method: 'POST',
      body: { email },
    })
  }

  async function verifyReset(email: string, code: string): Promise<{ valid: boolean }> {
    return $fetch('/api/bff/auth/password-reset/verify', {
      method: 'POST',
      body: { email, code },
    })
  }

  async function confirmReset(email: string, code: string, newPassword: string): Promise<{ status: 'ok' }> {
    return $fetch('/api/bff/auth/password-reset/confirm', {
      method: 'POST',
      body: { email, code, new_password: newPassword },
    })
  }

  return {
    requestReset,
    verifyReset,
    confirmReset,
  }
}
