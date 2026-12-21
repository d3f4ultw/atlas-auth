// ── Shared type predicates ──────────────────────────────────────────────

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null
}
function isString(v: unknown): v is string { return typeof v === 'string' }
function isFiniteInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v) && Number.isInteger(v)
}
function isBoolean(v: unknown): v is boolean { return typeof v === 'boolean' }

// ── Shared shape validators ────────────────────────────────────────────

export function isTokenResponse(v: unknown): v is TokenResponse {
  return isRecord(v) && isString(v.access_token) && isString(v.refresh_token)
}

export function isUserObject(v: unknown): v is UserObject {
  return isRecord(v) && isString(v.id) && isString(v.email)
    && (v.name === undefined || v.name === null || isString(v.name))
    && (v.first_name === undefined || v.first_name === null || isString(v.first_name))
    && (v.last_name === undefined || v.last_name === null || isString(v.last_name))
    && (v.has_password === undefined || isBoolean(v.has_password))
    && (v.email_verified_at === undefined || v.email_verified_at === null || isString(v.email_verified_at))
}

export function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every(isString)
}

// ── Per-endpoint validators ────────────────────────────────────────────

export function isAuthServerLoginResponse(v: unknown): v is AuthServerLoginResponse {
  if (!isRecord(v) || !isUserObject(v.user)) return false
  const hasTokens = isRecord(v.tokens)
  const hasChallenge = isString(v.challenge_token)
  if (hasTokens === hasChallenge) return false
  if (v.challenge_type !== undefined && !isString(v.challenge_type)) return false
  if (hasTokens) return isTokenResponse(v.tokens)
  return true
}

export function isAuthServerChallengeResponse(v: unknown): v is AuthServerChallengeResponse {
  return isRecord(v) && isUserObject(v.user) && isTokenResponse(v.tokens)
}

export function isEnrollResponse(v: unknown): v is EnrollResponse {
  return isRecord(v) && isString(v.secret_display) && isString(v.uri)
}

export function isRecoveryCodesResponse(v: unknown): v is RecoveryCodesResponse {
  return isRecord(v) && isStringArray(v.recovery_codes)
}

export function isSensitiveReauthStartResponse(v: unknown): v is SensitiveReauthStartResponse {
  return isRecord(v)
    && (v.challenge_id === undefined || isString(v.challenge_id))
    && (v.step === 'password' || v.step === 'factor' || v.step === 'google')
    && (v.step === 'google' ? v.challenge_id === undefined : isString(v.challenge_id))
}

export function isSensitiveGoogleReauthStartResponse(v: unknown): v is SensitiveGoogleReauthStartResponse {
  return isRecord(v) && isString(v.transaction_id) && isString(v.authorization_url)
}

export function isSensitiveGoogleReauthCallbackResponse(v: unknown): v is SensitiveGoogleReauthCallbackResponse {
  return isRecord(v) && isString(v.access_grant_id)
}

export function isSensitiveReauthPasswordResponse(v: unknown): v is SensitiveReauthPasswordResponse {
  return isRecord(v) && (v.step === 'factor' || v.step === 'access')
}

export function isSensitiveReauthFinalizeResponse(v: unknown): v is SensitiveReauthFinalizeResponse {
  if (!isRecord(v)) return false
  if (
    v.action !== 'disable_two_factor'
    && v.action !== 'regenerate_recovery_codes'
    && v.action !== 'access_password_update'
  ) return false
  return v.recovery_codes === undefined || isStringArray(v.recovery_codes)
}

export function isTwoFactorStatus(v: unknown): v is TwoFactorStatus {
  return isRecord(v) && isBoolean(v.enabled)
    && (v.totp_enrolled_at === undefined || isString(v.totp_enrolled_at))
    && isFiniteInt(v.recovery_codes_count)
}

export function isSessionListItem(v: unknown): v is SessionListItem {
  return isRecord(v) && isString(v.id) && isString(v.expires_at) && isString(v.created_at)
    && isBoolean(v.is_current)
    && (v.user_agent === undefined || isString(v.user_agent))
    && (v.ip_address === undefined || isString(v.ip_address))
    && (v.last_seen_at === undefined || isString(v.last_seen_at))
    && (v.revoked_at === undefined || isString(v.revoked_at))
}

export function isSessionListResponse(v: unknown): v is SessionListResponse {
  return isRecord(v) && Array.isArray(v.sessions) && v.sessions.every(isSessionListItem)
}

export function isLogoutOthersResponse(v: unknown): v is LogoutOthersResponse {
  return isRecord(v) && isFiniteInt(v.revoked_count)
}

export function isRevokeSessionResponse(v: unknown): v is RevokeSessionResponse {
  return isRecord(v) && isBoolean(v.revoked)
}

export function isOAuthCapabilities(v: unknown): v is OAuthCapabilities {
  return isRecord(v) && isBoolean(v.google_oauth_enabled)
}

// ── OAuth callback validator (Google OAuth bare payload) ───────────────

function isOAuthCallbackSession(v: unknown): v is OAuthCallbackSession {
  return isRecord(v) && isString(v.id) && isString(v.user_id)
    && isString(v.expires_at) && isString(v.created_at)
    && (v.user_agent === undefined || v.user_agent === null || isString(v.user_agent))
    && (v.ip_address === undefined || v.ip_address === null || isString(v.ip_address))
}

/**
 * Validates the bare OAuth callback payload returned by the AuthServer
 * `/auth/oauth/google/callback` endpoint.
 *
 * Two mutually-exclusive valid shapes:
 *   - Session path: `user` + `tokens` + `session` (no challenge fields)
 *   - Challenge path: `user` + `challenge_token` + `challenge_type` (no tokens/session)
 *
 * Mixed (e.g. tokens + challenge_token), incomplete (e.g. tokens without
 * session, or challenge_token without challenge_type), and malformed payloads
 * are rejected.
 */
export function isOAuthCallbackResponse(v: unknown): v is OAuthCallbackResponse {
  if (!isRecord(v) || !isUserObject(v.user)) return false

  const hasTokens = isRecord(v.tokens) && isTokenResponse(v.tokens)
  const hasSession = isRecord(v.session) && isOAuthCallbackSession(v.session)
  const hasChallengeToken = isString(v.challenge_token)
  const hasChallengeType = isString(v.challenge_type)

  // Challenge path: both challenge fields present, no tokens or session
  if (hasChallengeToken && hasChallengeType) {
    if (isRecord(v.tokens) || isRecord(v.session)) return false
    return true
  }

  // Session path: tokens + session valid, no challenge fields
  if (hasTokens && hasSession) {
    if (isString(v.challenge_token) || isString(v.challenge_type)) return false
    return true
  }

  // Incomplete or mixed: reject
  return false
}

// ── Public types (consumed by BFF routes) ──────────────────────────────

export interface TokenResponse {
  access_token: string
  refresh_token: string
}

export interface UserObject {
  id: string
  email: string
  name?: string | null
  first_name?: string | null
  last_name?: string | null
  has_password?: boolean
  email_verified_at?: string | null
}

export interface AuthServerLoginResponse {
  user: UserObject
  tokens?: TokenResponse
  challenge_token?: string
  challenge_type?: string
}

export interface AuthServerChallengeResponse {
  user: UserObject
  tokens: TokenResponse
}

export interface EnrollResponse {
  secret_display: string
  uri: string
}

export interface RecoveryCodesResponse {
  recovery_codes: string[]
}

export interface SensitiveReauthStartResponse {
  challenge_id?: string
  step: 'password' | 'factor' | 'google'
}

export interface SensitiveGoogleReauthStartResponse {
  transaction_id: string
  authorization_url: string
}

export interface SensitiveGoogleReauthCallbackResponse {
  access_grant_id: string
}

export interface SensitiveReauthPasswordResponse {
  step: 'factor' | 'access'
}

export interface SensitiveReauthFinalizeResponse {
  action: 'disable_two_factor' | 'regenerate_recovery_codes' | 'access_password_update'
  recovery_codes?: string[]
}

export interface TwoFactorStatus {
  enabled: boolean
  totp_enrolled_at?: string
  recovery_codes_count: number
}

export interface SessionListItem {
  id: string
  user_agent?: string
  ip_address?: string
  last_seen_at?: string
  expires_at: string
  revoked_at?: string
  created_at: string
  is_current: boolean
}

export interface SessionListResponse {
  sessions: SessionListItem[]
}

export interface LogoutOthersResponse {
  revoked_count: number
}

export interface RevokeSessionResponse {
  revoked: boolean
}

export interface OAuthCallbackSession {
  id: string
  user_id: string
  user_agent?: string | null
  ip_address?: string | null
  expires_at: string
  created_at: string
}

export interface OAuthCallbackResponse {
  user: UserObject
  session?: OAuthCallbackSession
  tokens?: TokenResponse
  challenge_token?: string
  challenge_type?: string
}

export interface OAuthCapabilities {
  google_oauth_enabled: boolean
}

export interface PasswordResetMessageResponse {
  message: string
}

export interface RegisterResponse {
  continuation_secret: string
}

export interface PasswordResetVerifyResponse {
  valid: boolean
}

export function isPasswordResetMessageResponse(v: unknown): v is PasswordResetMessageResponse {
  return isRecord(v) && isString(v.message)
}

export function isRegisterResponse(v: unknown): v is RegisterResponse {
  return isRecord(v)
    && Object.keys(v).length === 1
    && isString(v.continuation_secret)
    && /^[a-f0-9]{64}$/.test(v.continuation_secret)
}

export function isPasswordResetVerifyResponse(v: unknown): v is PasswordResetVerifyResponse {
  return isRecord(v) && isBoolean(v.valid)
}
