import { createError, type H3Event } from 'h3'
import { buildAuthServerUrl } from './authserver'
import { fetchAuthServer } from './authserver-transport'
import { buildAuthServerHeaders } from './auth-client-headers'
import { getCanonicalClientIp, isClientIpBoundaryError } from './client-ip-request'

export enum AuthErrorCode {
  INVALID_CREDENTIALS = 'INVALID_CREDENTIALS',
  PASSWORD_REQUIRED = 'PASSWORD_REQUIRED',
  VALIDATION_ERROR = 'VALIDATION_ERROR',
  ACCESS_TOKEN_EXPIRED = 'ACCESS_TOKEN_EXPIRED',
  REFRESH_TOKEN_EXPIRED = 'REFRESH_TOKEN_EXPIRED',
  REFRESH_REUSE_DETECTED = 'REFRESH_REUSE_DETECTED',
  SESSION_REVOKED = 'SESSION_REVOKED',
  CHALLENGE_INVALID = 'CHALLENGE_INVALID',
  TWO_FACTOR_VISIT_REQUIRED = 'TWO_FACTOR_VISIT_REQUIRED',
  PASSWORD_UPDATE_ACCESS_REQUIRED = 'PASSWORD_UPDATE_ACCESS_REQUIRED',
  PROVIDER_REAUTH_REQUIRED = 'PROVIDER_REAUTH_REQUIRED',
  PROVIDER_REAUTH_FAILED = 'PROVIDER_REAUTH_FAILED',
  PROVIDER_IDENTITY_MISMATCH = 'PROVIDER_IDENTITY_MISMATCH',
  SENSITIVE_TRANSACTION_EXPIRED = 'SENSITIVE_TRANSACTION_EXPIRED',
  SENSITIVE_ACCESS_DENIED = 'SENSITIVE_ACCESS_DENIED',
  NETWORK_ERROR = 'NETWORK_ERROR',
  RATE_LIMITED = 'RATE_LIMITED',
  RESEND_COOLDOWN = 'RESEND_COOLDOWN',
  RESEND_LIMIT_REACHED = 'RESEND_LIMIT_REACHED',
  ACCOUNT_RESEND_LIMIT_REACHED = 'ACCOUNT_RESEND_LIMIT_REACHED',
  // Keep the internal AuthServer namespace distinct from BffErrorCode.SERVER_ERROR.
  // Several routes intentionally pass through genuine BFF errors before mapping
  // AuthServer failures; a shared wire value makes those two origins ambiguous.
  SERVER_ERROR = 'AUTH_SERVER_ERROR',
}

export interface AuthServerResponse<T> {
  status?: 'ok'
  data?: T
  error?: {
    code: string
    message: string
  }
}

type RuntimeValidator<T> = (value: unknown) => value is T

interface BaseCallAuthServerOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH'
  headers?: Record<string, string>
  body?: unknown
  token?: string
  signal?: AbortSignal
}

type DataCallAuthServerOptions<T> = BaseCallAuthServerOptions & {
  validate: RuntimeValidator<T>
  expectNoData?: never
}

type NoDataCallAuthServerOptions = BaseCallAuthServerOptions & {
  expectNoData: true
  validate?: never
}

export type CallAuthServerOptions<T = never> =
  | DataCallAuthServerOptions<T>
  | NoDataCallAuthServerOptions

export function validateAuthServerEnvelope(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object') return false
  const obj = value as Record<string, unknown>
  const hasStatus = 'status' in obj
  const hasError = 'error' in obj
  if (hasStatus === hasError) return false
  if (hasStatus) return obj.status === 'ok'
  if (!obj.error || typeof obj.error !== 'object') return false
  const error = obj.error as Record<string, unknown>
  return typeof error.code === 'string' && typeof error.message === 'string'
}

export function extractErrorCode(response: AuthServerResponse<unknown> | null | undefined): AuthErrorCode {
  const message = response?.error?.message?.toLowerCase().trim() ?? ''
  const coarseCode = response?.error?.code

  if (message.includes('invalid credentials')) {
    return AuthErrorCode.INVALID_CREDENTIALS
  }
  if (message.includes('local password is required to confirm access')) {
    return AuthErrorCode.PASSWORD_REQUIRED
  }
  if (message.includes('provider reauthentication is required')) {
    return AuthErrorCode.PROVIDER_REAUTH_REQUIRED
  }
  if (message.includes('provider reauthentication failed')) {
    return AuthErrorCode.PROVIDER_REAUTH_FAILED
  }
  if (message.includes('provider identity mismatch')) {
    return AuthErrorCode.PROVIDER_IDENTITY_MISMATCH
  }
  if (message.includes('sensitive reauthentication transaction expired')) {
    return AuthErrorCode.SENSITIVE_TRANSACTION_EXPIRED
  }
  if (message.includes('sensitive access denied')) {
    return AuthErrorCode.SENSITIVE_ACCESS_DENIED
  }
  if (message.includes('user not found')) {
    return AuthErrorCode.INVALID_CREDENTIALS
  }
  if (message.includes('invalid refresh token')) {
    return AuthErrorCode.REFRESH_TOKEN_EXPIRED
  }
  if (message.includes('invalid or expired access token')) {
    return AuthErrorCode.ACCESS_TOKEN_EXPIRED
  }
  if (message.includes('missing or invalid authorization header')) {
    return AuthErrorCode.ACCESS_TOKEN_EXPIRED
  }
  if (message.includes('invalid or expired session')) {
    return AuthErrorCode.SESSION_REVOKED
  }
  if (message.includes('invalid totp or recovery code')) {
    return AuthErrorCode.CHALLENGE_INVALID
  }
  if (message.includes('challenge not found, expired, or already used')) {
    return AuthErrorCode.CHALLENGE_INVALID
  }
  if (message.includes('sensitive re-authentication challenge is invalid or expired')) {
    return AuthErrorCode.CHALLENGE_INVALID
  }
  if (
    coarseCode === 'two_factor_visit_required'
    || message.includes('active two-factor management visit is required')
  ) {
    return AuthErrorCode.TWO_FACTOR_VISIT_REQUIRED
  }
  if (
    coarseCode === 'password_update_access_required'
    || message.includes('active password-update access grant is required')
  ) {
    return AuthErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED
  }
  if (message.includes('turnstile token required') || message.includes('turnstile verification failed')) {
    return AuthErrorCode.VALIDATION_ERROR
  }

  if (coarseCode === 'validation') {
    return AuthErrorCode.VALIDATION_ERROR
  }
  if (coarseCode === 'internal' || coarseCode === 'config') {
    return AuthErrorCode.SERVER_ERROR
  }
  if (coarseCode === 'rate_limited') {
    return AuthErrorCode.RATE_LIMITED
  }
  if (coarseCode === 'resend_cooldown') {
    return AuthErrorCode.RESEND_COOLDOWN
  }
  if (coarseCode === 'resend_limit_reached') {
    return AuthErrorCode.RESEND_LIMIT_REACHED
  }
  if (coarseCode === 'account_resend_limit_reached') {
    return AuthErrorCode.ACCOUNT_RESEND_LIMIT_REACHED
  }

  return AuthErrorCode.SERVER_ERROR
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

export function extractAuthMessage(body: unknown): string | undefined {
  if (!isRecord(body)) return undefined
  const error = body.error
  if (!isRecord(error)) return undefined
  const message = error.message
  if (typeof message !== 'string') return undefined
  return message
}

export async function callAuthServer<T>(
  event: H3Event,
  path: string,
  options: DataCallAuthServerOptions<T>,
): Promise<T>
export async function callAuthServer(
  event: H3Event,
  path: string,
  options: NoDataCallAuthServerOptions,
): Promise<void>
export async function callAuthServer<T>(
  event: H3Event,
  path: string,
  options: CallAuthServerOptions<T>,
): Promise<T | void> {
  const url = buildAuthServerUrl(path)

  try {
    const clientIp = getCanonicalClientIp(event)
    const headers = buildAuthServerHeaders(options, clientIp.value)

    const body =
      options.body !== undefined && headers.get('Content-Type') === 'application/json'
        ? JSON.stringify(options.body)
        : (options.body as BodyInit | undefined)

    const response = await fetchAuthServer(url, {
      method: options.method ?? 'GET',
      headers,
      body,
      signal: options.signal,
    })

    const parsed = await response.json().catch(() => undefined)

    if (!validateAuthServerEnvelope(parsed)) {
      throw createError({
        statusCode: 502,
        statusMessage: AuthErrorCode.SERVER_ERROR,
      })
    }
    const data = parsed as AuthServerResponse<unknown>

    if (!response.ok || data.error) {
      const err = createError({
        statusCode: response.status || 500,
        statusMessage: extractErrorCode(data),
      })
      // Server-side-only upstream message: h3 serializes only known fields
      // (data, statusCode, statusMessage, message, stack, url). A non-enumerable
      // property never reaches the browser JSON response but remains readable
      // by server-side consumers.
      Object.defineProperty(err, 'authMessage', {
        value: extractAuthMessage(parsed),
        enumerable: false,
      })
      throw err
    }

    const payload = data.data

    if (options.expectNoData === true) {
      if (payload !== undefined) {
        throw createError({ statusCode: 502, statusMessage: AuthErrorCode.SERVER_ERROR })
      }
      return
    }

    if (payload === undefined || !options.validate(payload)) {
      throw createError({
        statusCode: 502,
        statusMessage: AuthErrorCode.SERVER_ERROR,
      })
    }

    return payload
  } catch (err) {
    if (isClientIpBoundaryError(err)) {
      throw createError({
        statusCode: 500,
        statusMessage: AuthErrorCode.SERVER_ERROR,
        cause: err,
      })
    }
    if (err instanceof TypeError) {
      throw createError({
        statusCode: 503,
        statusMessage: AuthErrorCode.NETWORK_ERROR,
        cause: err,
      })
    }
    throw err
  }
}
