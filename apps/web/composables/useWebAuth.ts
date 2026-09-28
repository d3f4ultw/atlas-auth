/**
 * Browser-safe auth helpers.
 *
 * All operations are proxied through the Nuxt BFF routes under
 * `/api/bff/auth/*`. Tokens and challenge credentials stay server-side;
 * this composable exposes only the safe user profile and status shapes.
 */

import type { AuthIdentity } from '~/utils/auth-identity'

export type User = AuthIdentity

export interface LoginResponse {
  user?: User
  authenticated?: boolean
  requires2fa?: boolean
  requiresEmailVerification?: boolean
  error?: string
}

export interface RegisterResponse {
  status?: 'accepted'
  error?: string
}

export interface Verify2faResponse {
  user?: User
  authenticated?: boolean
  error?: string
}

export interface VerifyEmailResponse {
  user?: User
  authenticated?: boolean
  error?: string
}

export interface ResendEmailResponse {
  status?: 'ok'
  error?: string
  retryAfterSeconds?: number
}

export function useWebAuth() {
  async function login(email: string, password: string, turnstileToken?: string): Promise<LoginResponse> {
    return $fetch('/api/bff/auth/login', {
      method: 'POST',
      body: {
        email,
        password,
        ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
      },
    })
  }

  async function register(
    firstName: string,
    lastName: string,
    email: string,
    password: string,
    turnstileToken?: string,
  ): Promise<RegisterResponse> {
    return $fetch('/api/bff/auth/register', {
      method: 'POST',
      body: {
        firstName,
        lastName,
        email,
        password,
        ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
      },
    })
  }

  async function logout(): Promise<{ status: 'ok' }> {
    return $fetch('/api/bff/auth/logout', {
      method: 'POST',
    })
  }

  async function verify2fa(code: string): Promise<Verify2faResponse> {
    return $fetch('/api/bff/auth/2fa/challenge', {
      method: 'POST',
      body: { code },
    })
  }

  async function verifyEmailVerification(code: string): Promise<VerifyEmailResponse> {
    return $fetch('/api/bff/auth/email-verification/challenge-verify', {
      method: 'POST',
      body: { code },
    })
  }

  async function verifyRegistrationContinuation(code: string): Promise<VerifyEmailResponse> {
    return $fetch('/api/bff/auth/registration-continuation-verify', {
      method: 'POST',
      body: { code },
    })
  }

  async function resendEmailVerification(): Promise<ResendEmailResponse> {
    return $fetch('/api/bff/auth/email-verification/challenge-resend', {
      method: 'POST',
    })
  }

  async function resendRegistrationContinuation(): Promise<ResendEmailResponse> {
    return $fetch('/api/bff/auth/registration-continuation-resend', { method: 'POST' })
  }

  async function changePassword(
    currentPassword: string,
    newPassword: string,
  ): Promise<{ status: 'ok' }> {
    return $fetch('/api/bff/auth/change-password', {
      method: 'POST',
      body: { currentPassword, newPassword },
    })
  }

  return {
    login,
    register,
    logout,
    verify2fa,
    verifyEmailVerification,
    verifyRegistrationContinuation,
    resendEmailVerification,
    resendRegistrationContinuation,
    changePassword,
  }
}
