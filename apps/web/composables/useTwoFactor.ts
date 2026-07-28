/**
 * Browser-safe TOTP 2FA management helpers.
 *
 * All operations are proxied through the Nuxt BFF routes under
 * `/api/bff/auth/2fa/*` and `/api/bff/security/2fa-status`.
 * Tokens, challenge credentials, and recovery codes stay server-side;
 * this composable exposes only the typed action shapes callers need.
 */

import type { TwoFactorStatus } from './useSecurity'

export interface TwoFactorEnrollResponse {
  secret_display: string
  uri: string
}

export interface TwoFactorConfirmResponse {
  recovery_codes: string[]
}

export interface TwoFactorRegenerateResponse {
  recovery_codes: string[]
}

export interface TwoFactorDisablePayload {
  code: string
  password?: string
}

export interface TwoFactorDisableResult {
  ok: true
}

export { type TwoFactorStatus }

export function useTwoFactor() {
  async function enrollTwoFactor(): Promise<TwoFactorEnrollResponse> {
    return $fetch('/api/bff/auth/2fa/enroll', { method: 'POST' })
  }

  async function confirmTwoFactor(code: string): Promise<TwoFactorConfirmResponse> {
    return $fetch('/api/bff/auth/2fa/confirm', {
      method: 'POST',
      body: { code },
    })
  }

  async function disableTwoFactor(payload: TwoFactorDisablePayload): Promise<TwoFactorDisableResult> {
    await $fetch('/api/bff/auth/2fa/disable', {
      method: 'POST',
      body: payload,
    })
    return { ok: true }
  }

  async function regenerateRecoveryCodes(code: string): Promise<TwoFactorRegenerateResponse> {
    return $fetch('/api/bff/auth/2fa/recovery-codes/regenerate', {
      method: 'POST',
      body: { code },
    })
  }

  async function refreshTwoFactorStatus(): Promise<TwoFactorStatus> {
    return $fetch('/api/bff/security/2fa-status')
  }

  return {
    enrollTwoFactor,
    confirmTwoFactor,
    disableTwoFactor,
    regenerateRecoveryCodes,
    refreshTwoFactorStatus,
  }
}
