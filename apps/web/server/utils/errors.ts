import { createError, getRequestHeader, setResponseStatus, type H3Event } from 'h3'
import { AuthErrorCode } from './auth-client'

/**
 * BFF error codes — used by server routes and utilities to produce
 * consistent error responses without leaking implementation details.
 *
 * Every code is a short machine-readable string. Routes expose it in the
 * `statusMessage` (for thrown errors) or in the response body under the
 * `error` key (for caught-and-returned errors).
 */
export enum BffErrorCode {
  /** Request is not authenticated (missing/invalid session cookie). */
  UNAUTHORIZED = 'UNAUTHORIZED',
  /** Session cookie exists but the session has expired. */
  SESSION_EXPIRED = 'SESSION_EXPIRED',
  /** Session has been explicitly revoked (log-out, refresh reuse). */
  SESSION_REVOKED = 'SESSION_REVOKED',
  /** Client sent malformed or missing request data. */
  VALIDATION_ERROR = 'VALIDATION_ERROR',
  /** The requested password-gated action requires a local password. */
  PASSWORD_REQUIRED = 'PASSWORD_REQUIRED',
  PROVIDER_REAUTH_REQUIRED = 'PROVIDER_REAUTH_REQUIRED',
  PROVIDER_REAUTH_FAILED = 'PROVIDER_REAUTH_FAILED',
  PROVIDER_IDENTITY_MISMATCH = 'PROVIDER_IDENTITY_MISMATCH',
  SENSITIVE_TRANSACTION_EXPIRED = 'SENSITIVE_TRANSACTION_EXPIRED',
  SENSITIVE_ACCESS_DENIED = 'SENSITIVE_ACCESS_DENIED',
  /** The current session has no valid Two-Factor page-access grant. */
  TWO_FACTOR_ACCESS_REQUIRED = 'TWO_FACTOR_ACCESS_REQUIRED',
  /** A sensitive mutation was attempted without an active management visit. */
  TWO_FACTOR_VISIT_REQUIRED = 'TWO_FACTOR_VISIT_REQUIRED',
  /** The password-update page/mutation has no valid action-bound grant. */
  PASSWORD_UPDATE_ACCESS_REQUIRED = 'PASSWORD_UPDATE_ACCESS_REQUIRED',
  /** New password equals the verified current password. */
  PASSWORD_REUSE = 'PASSWORD_REUSE',
  /** AuthServer rejected the request because its generic rate limit was exceeded. */
  RATE_LIMITED = 'RATE_LIMITED',
  /** Email-verification resend rejected: the 3-minute cooldown is still active. */
  RESEND_COOLDOWN = 'RESEND_COOLDOWN',
  /** Email-verification resend rejected: the per-challenge resend limit was reached. */
  RESEND_LIMIT_REACHED = 'RESEND_LIMIT_REACHED',
  /** Email-verification resend rejected: the account-level rolling-window limit was reached. */
  ACCOUNT_RESEND_LIMIT_REACHED = 'ACCOUNT_RESEND_LIMIT_REACHED',
  /** AuthServer (Rust backend) returned an error. */
  UPSTREAM_AUTH_ERROR = 'UPSTREAM_AUTH_ERROR',
  /** Web database (PostgreSQL via pg) is unreachable or not configured. */
  WEB_DB_ERROR = 'WEB_DB_ERROR',
  /** Network failure while reaching the AuthServer. */
  NETWORK_ERROR = 'NETWORK_ERROR',
  /** Unclassified internal server error. */
  SERVER_ERROR = 'SERVER_ERROR',
  /** Request origin failed the CSRF boundary check. */
  FORBIDDEN = 'FORBIDDEN',
}

/**
 * Throws an h3 error with a typed BFF error code as the status message.
 *
 * Routes use this instead of raw `createError` so every error response is
 * consistent and the browser never sees implementation details.
 *
 * @param event  The current h3 request event.
 * @param code   The BFF error code to include in the response.
 * @param status HTTP status code (default 400).
 */
/**
 * Safely extracts the `statusMessage` property from an unknown error object
 * thrown by h3's `createError`. Returns `undefined` for any value that is not
 * an h3 error (missing or non-string `statusMessage`).
 *
 * Replaces the unsafe pattern `(err as { statusMessage?: string }).statusMessage`
 * found throughout server BFF routes.
 */
export function getH3ErrorMessage(err: unknown): string | undefined {
  if (err && typeof err === 'object') {
    const maybe = err as Record<string, unknown>
    if (typeof maybe.statusMessage === 'string') return maybe.statusMessage
  }
  return undefined
}

export function sendBffError(event: H3Event, code: BffErrorCode, status = 400): never {
  setResponseStatus(event, status)
  throw createError({
    statusCode: status,
    statusMessage: code,
  })
}

/**
 * Maps an AuthErrorCode (from callAuthServer) to the corresponding
 * client-safe BffErrorCode. This prevents raw AuthServer error codes
 * from leaking to the browser.
 */
export function mapAuthErrorToBff(code: AuthErrorCode): { bffCode: BffErrorCode; status: number } {
  switch (code) {
    case AuthErrorCode.INVALID_CREDENTIALS:
      return { bffCode: BffErrorCode.UNAUTHORIZED, status: 401 }
    case AuthErrorCode.PASSWORD_REQUIRED:
      return { bffCode: BffErrorCode.PASSWORD_REQUIRED, status: 403 }
    case AuthErrorCode.PROVIDER_REAUTH_REQUIRED:
      return { bffCode: BffErrorCode.PROVIDER_REAUTH_REQUIRED, status: 403 }
    case AuthErrorCode.PROVIDER_REAUTH_FAILED:
      return { bffCode: BffErrorCode.PROVIDER_REAUTH_FAILED, status: 400 }
    case AuthErrorCode.PROVIDER_IDENTITY_MISMATCH:
      return { bffCode: BffErrorCode.PROVIDER_IDENTITY_MISMATCH, status: 403 }
    case AuthErrorCode.SENSITIVE_TRANSACTION_EXPIRED:
      return { bffCode: BffErrorCode.SENSITIVE_TRANSACTION_EXPIRED, status: 400 }
    case AuthErrorCode.SENSITIVE_ACCESS_DENIED:
      return { bffCode: BffErrorCode.SENSITIVE_ACCESS_DENIED, status: 403 }
    case AuthErrorCode.ACCESS_TOKEN_EXPIRED:
    case AuthErrorCode.REFRESH_TOKEN_EXPIRED:
      return { bffCode: BffErrorCode.SESSION_EXPIRED, status: 401 }
    case AuthErrorCode.REFRESH_REUSE_DETECTED:
    case AuthErrorCode.SESSION_REVOKED:
      return { bffCode: BffErrorCode.SESSION_REVOKED, status: 401 }
    case AuthErrorCode.VALIDATION_ERROR:
    case AuthErrorCode.CHALLENGE_INVALID:
      return { bffCode: BffErrorCode.VALIDATION_ERROR, status: 400 }
    case AuthErrorCode.TWO_FACTOR_VISIT_REQUIRED:
      return { bffCode: BffErrorCode.TWO_FACTOR_VISIT_REQUIRED, status: 403 }
    case AuthErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED:
      return { bffCode: BffErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED, status: 403 }
    case AuthErrorCode.RATE_LIMITED:
      return { bffCode: BffErrorCode.RATE_LIMITED, status: 429 }
    case AuthErrorCode.NETWORK_ERROR:
      return { bffCode: BffErrorCode.NETWORK_ERROR, status: 503 }
    case AuthErrorCode.SERVER_ERROR:
      return { bffCode: BffErrorCode.UPSTREAM_AUTH_ERROR, status: 503 }
    default:
      return { bffCode: BffErrorCode.SERVER_ERROR, status: 500 }
  }
}

/**
 * Rejects cross-origin requests (CSRF defense-in-depth) on state-changing
 * routes by validating the request origin against the configured web URL.
 *
 * Normalizes both values with `new URL(url).origin` and compares exactly.
 * Missing headers are allowed in development (curl/Postman) and rejected
 * in production. Malformed, `null`, and cross-origin values are always
 * rejected. A missing or invalid `runtimeConfig.public.webUrl` fails
 * closed in production and skips the check in development.
 */
export function requireOrigin(event: H3Event): void {
  const config = useRuntimeConfig()
  const configuredUrl = config.public.webUrl as string | undefined

  // Parse and validate the configured allowed origin.
  if (!configuredUrl) {
    if (import.meta.dev) return
    sendBffError(event, BffErrorCode.FORBIDDEN, 403)
  }

  let allowed: string
  try {
    allowed = new URL(configuredUrl).origin
  } catch {
    if (import.meta.dev) return
    sendBffError(event, BffErrorCode.FORBIDDEN, 403)
  }

  // Extract the request origin (Origin header, fallback to Referer).
  const candidateRaw = getRequestHeader(event, 'origin') ?? getRequestHeader(event, 'referer') ?? ''

  if (!candidateRaw) {
    if (import.meta.dev) return
    sendBffError(event, BffErrorCode.FORBIDDEN, 403)
  }

  if (candidateRaw === 'null') {
    sendBffError(event, BffErrorCode.FORBIDDEN, 403)
  }

  let candidate: string
  try {
    candidate = new URL(candidateRaw).origin
  } catch {
    sendBffError(event, BffErrorCode.FORBIDDEN, 403)
  }

  if (candidate !== allowed) {
    sendBffError(event, BffErrorCode.FORBIDDEN, 403)
  }
}
