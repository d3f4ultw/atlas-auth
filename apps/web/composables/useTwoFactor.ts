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

export type SensitiveTwoFactorAction =
  | 'disableTwoFactor'
  | 'regenerateRecoveryCodes'
  | 'accessTwoFactorManagement'
  | 'accessPasswordUpdate'

export type SensitiveReauthPurpose = 'mutation' | 'access'
export type SensitiveReauthCancelPurpose = SensitiveReauthPurpose

export interface SensitiveReauthStartResponse {
  step: 'password' | 'factor' | 'google'
}

export interface SensitiveGoogleReauthStartResponse {
  authorization_url: string
}

export interface SensitiveReauthPasswordResponse {
  step: 'factor' | 'access'
}

export interface SensitiveReauthFinalizeResponse {
  action: 'disable_two_factor' | 'regenerate_recovery_codes' | 'access_password_update'
  recovery_codes?: string[]
}

export { type TwoFactorStatus }

export function useTwoFactor() {
  async function enrollTwoFactor(): Promise<TwoFactorEnrollResponse> {
    const correlationId = globalThis.crypto.randomUUID()
    const startedAt = performance.now()

    try {
      return await $fetch('/api/bff/auth/2fa/enroll', {
        method: 'POST',
      })
    } finally {
      console.log(JSON.stringify({
        event: 'client.two_factor.enroll.total',
        correlationId,
        durationMs: Math.round((performance.now() - startedAt) * 100) / 100,
      }))
    }
  }

  async function confirmTwoFactor(code: string): Promise<TwoFactorConfirmResponse> {
    return $fetch('/api/bff/auth/2fa/confirm', {
      method: 'POST',
      body: { code },
    })
  }

  async function startSensitiveReauth(action: SensitiveTwoFactorAction): Promise<SensitiveReauthStartResponse> {
    return $fetch('/api/bff/auth/2fa/sensitive/start', {
      method: 'POST',
      body: { action },
    })
  }

  async function startSensitiveGoogleReauth(): Promise<SensitiveGoogleReauthStartResponse> {
    return $fetch('/api/bff/auth/2fa/sensitive/google/start', {
      method: 'POST',
    })
  }

  async function verifySensitiveReauthPassword(
    password: string,
    purpose: SensitiveReauthPurpose = 'mutation',
  ): Promise<SensitiveReauthPasswordResponse> {
    return $fetch('/api/bff/auth/2fa/sensitive/password', {
      method: 'POST',
      body: { password, purpose },
    })
  }

  async function finalizeSensitiveReauth(code: string): Promise<SensitiveReauthFinalizeResponse> {
    return $fetch('/api/bff/auth/2fa/sensitive/finalize', {
      method: 'POST',
      body: { code },
    })
  }

  async function cancelSensitiveReauth(
    purpose: SensitiveReauthCancelPurpose = 'mutation',
  ): Promise<{ status: 'ok' }> {
    return $fetch('/api/bff/auth/2fa/sensitive/cancel', {
      method: 'POST',
      body: { purpose },
    })
  }

  async function validateSensitiveReauthAccess(): Promise<void> {
    await $fetch('/api/bff/auth/2fa/sensitive/access', {
      method: 'GET',
      credentials: 'same-origin',
    })
  }

  async function endSensitiveReauthAccess(): Promise<{ status: 'ok' }> {
    return $fetch('/api/bff/auth/2fa/sensitive/access/end', {
      method: 'POST',
      credentials: 'same-origin',
    })
  }

  async function startPasswordUpdateAccess(): Promise<SensitiveReauthStartResponse> {
    return $fetch('/api/bff/auth/2fa/sensitive/password-update/start', {
      method: 'POST',
    })
  }

  async function finalizePasswordUpdateAccess(code: string): Promise<SensitiveReauthFinalizeResponse> {
    return $fetch('/api/bff/auth/2fa/sensitive/password-update/finalize', {
      method: 'POST',
      body: { code },
    })
  }

  async function cancelPasswordUpdateAccess(): Promise<{ status: 'ok' }> {
    return $fetch('/api/bff/auth/2fa/sensitive/password-update/cancel', {
      method: 'POST',
    })
  }

  async function validatePasswordUpdateAccess(): Promise<void> {
    await $fetch('/api/bff/auth/2fa/sensitive/password-update/access', {
      method: 'GET',
      credentials: 'same-origin',
    })
  }

  async function endPasswordUpdateAccess(): Promise<{ status: 'ok' }> {
    return $fetch('/api/bff/auth/2fa/sensitive/password-update/access/end', {
      method: 'POST',
      credentials: 'same-origin',
    })
  }

  async function refreshTwoFactorStatus(): Promise<TwoFactorStatus> {
    return $fetch('/api/bff/security/2fa-status')
  }

  return {
    enrollTwoFactor,
    confirmTwoFactor,
    startSensitiveReauth,
    startSensitiveGoogleReauth,
    verifySensitiveReauthPassword,
    finalizeSensitiveReauth,
    cancelSensitiveReauth,
    validateSensitiveReauthAccess,
    endSensitiveReauthAccess,
    startPasswordUpdateAccess,
    finalizePasswordUpdateAccess,
    cancelPasswordUpdateAccess,
    validatePasswordUpdateAccess,
    endPasswordUpdateAccess,
    refreshTwoFactorStatus,
  }
}
