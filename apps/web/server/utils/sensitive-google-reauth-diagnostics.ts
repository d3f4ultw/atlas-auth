import { genCorrelationId } from './timing'

type SafeDiagnosticField = string | number | boolean

export function newSensitiveGoogleAccountConfirmationCorrelationId(): string {
  return genCorrelationId()
}

export function logSensitiveGoogleAccountConfirmation(
  event: string,
  correlationId: string,
  fields: Record<string, SafeDiagnosticField> = {},
): void {
  // Keep this evidence deliberately bounded: it identifies the sensitive
  // callback and redirect category without exposing OAuth or session data.
  const safeFields = Object.fromEntries(
    Object.entries(fields).filter(([key]) => [
      'browser_proof_present',
      'transaction_cookie_present',
      'state_present',
      'code_present',
      'provider_error_present',
      'callback_success',
      'emitted_status_code',
      'location_path_category',
      'destination',
      'reason',
      'error_code',
    ].includes(key)),
  )

  console.log(JSON.stringify({
    event,
    correlationId,
    callback_class: 'sensitive',
    ...safeFields,
  }))
}

const SAFE_AUTH_SERVER_CODES = new Set([
  'PROVIDER_REAUTH_REQUIRED',
  'PROVIDER_REAUTH_FAILED',
  'PROVIDER_IDENTITY_MISMATCH',
  'SENSITIVE_TRANSACTION_EXPIRED',
  'SENSITIVE_ACCESS_DENIED',
  'SESSION_EXPIRED',
  'SESSION_REVOKED',
  'NETWORK_ERROR',
  'SERVER_ERROR',
])

export function safeSensitiveGoogleReauthCode(value: unknown): string {
  return typeof value === 'string' && SAFE_AUTH_SERVER_CODES.has(value)
    ? value
    : 'UNKNOWN'
}
