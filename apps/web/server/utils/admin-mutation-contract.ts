import { isAdminUuid } from './admin-read-contract'

export type AdminAssignedRole = 'user' | 'admin' | 'support'
export type AdminTargetStatus = 'active' | 'pending_verification' | 'disabled' | 'locked' | 'suspended'
export type AdminAccountMutationAction = 'change_role' | 'suspend_account' | 'disable_account' | 'reactivate_account'
export type AdminEmailMutationAction = 'send_password_recovery_email' | 'resend_email_verification'

export interface AdminExpectedTarget {
  assigned_role: AdminAssignedRole
  status: AdminTargetStatus
  email_verified: boolean
  email: string
}

export type AdminMutationIntent =
  | { action: 'change_role'; target_user_id: string; expected_target: AdminExpectedTarget; parameters: { previous_role: AdminAssignedRole; new_role: AdminAssignedRole } }
  | { action: Exclude<AdminAccountMutationAction, 'change_role'> | AdminEmailMutationAction; target_user_id: string; expected_target: AdminExpectedTarget; parameters: Record<string, never> }
  | { action: 'revoke_session'; target_user_id: string; expected_target: AdminExpectedTarget; parameters: { management_id: string } }

export interface AdminOperationReference {
  operation_id: string
  expires_at: string
  tag: string
}

export interface AdminOperationReferenceV2 extends AdminOperationReference {
  version: 2
}

export interface AdminConfirmationCredentials {
  password: string
  totp_code: string
}

export interface AdminActionProof {
  proof_id: string
  proof_secret: string
  expires_at: string
}

export type AdminMutationResult =
  | { operation_id: string; outcome: 'committed' }
  | { operation_id: string; acceptance: 'durable'; dispatch_state: 'pending' }

export type AdminMutationErrorCode =
  | 'ADMIN_INVALID_REQUEST' | 'AUTH_REQUIRED' | 'SESSION_EXPIRED' | 'SESSION_REVOKED'
  | 'ADMIN_FORBIDDEN' | 'ADMIN_ASSURANCE_REQUIRED' | 'ADMIN_TARGET_NOT_FOUND'
  | 'ADMIN_SERVICE_UNAVAILABLE' | 'ADMIN_CONFIRMATION_UNAVAILABLE' | 'ADMIN_INTERNAL_ERROR' | 'ADMIN_CONFIRMATION_FAILED'
  | 'ADMIN_PROOF_INVALID' | 'ADMIN_PROOF_CONSUMED' | 'ADMIN_PROOF_EXPIRED'
  | 'ADMIN_STATE_CONFLICT' | 'ADMIN_OPERATION_CONFLICT' | 'ADMIN_TARGET_INELIGIBLE'
  | 'ADMIN_RATE_LIMITED' | 'ADMIN_OPERATION_UNAVAILABLE' | 'ADMIN_OUTCOME_UNKNOWN'

export interface AdminMutationError {
  code: AdminMutationErrorCode
  status: number
  operation_id?: string
}

type RecordValue = Record<string, unknown>
function isRecord(value: unknown): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function hasExactKeys(value: unknown, required: readonly string[], optional: readonly string[] = []): value is RecordValue {
  if (!isRecord(value)) return false
  const keys = Object.keys(value)
  return required.every(key => Object.hasOwn(value, key))
    && keys.every(key => required.includes(key) || optional.includes(key))
}

function isTimestamp(value: unknown): value is string {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value)
    && Number.isFinite(Date.parse(value))
    && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19)
}

function isRole(value: unknown): value is AdminAssignedRole {
  return value === 'user' || value === 'admin' || value === 'support'
}

function isStatus(value: unknown): value is AdminTargetStatus {
  return value === 'active' || value === 'pending_verification' || value === 'disabled'
    || value === 'locked' || value === 'suspended'
}

function parseExpectedTarget(value: unknown): AdminExpectedTarget | null {
  if (!hasExactKeys(value, ['assigned_role', 'status', 'email_verified', 'email'])) return null
  if (!isRole(value.assigned_role) || !isStatus(value.status) || typeof value.email_verified !== 'boolean'
    || typeof value.email !== 'string' || value.email.length < 1 || [...value.email].length > 254) return null
  return {
    assigned_role: value.assigned_role,
    status: value.status,
    email_verified: value.email_verified,
    email: value.email,
  }
}

export function parseAdminMutationIntent(value: unknown): AdminMutationIntent | null {
  if (!hasExactKeys(value, ['action', 'target_user_id', 'expected_target', 'parameters'])) return null
  if (!isAdminUuid(value.target_user_id)) return null
  const expected = parseExpectedTarget(value.expected_target)
  if (!expected || !isRecord(value.parameters)) return null

  if (value.action === 'change_role') {
    const parameters = value.parameters
    if (!hasExactKeys(parameters, ['previous_role', 'new_role']) || !isRole(parameters.previous_role)
      || !isRole(parameters.new_role) || parameters.previous_role !== expected.assigned_role
      || parameters.new_role === parameters.previous_role) return null
    return { action: 'change_role', target_user_id: value.target_user_id, expected_target: expected, parameters: { previous_role: parameters.previous_role, new_role: parameters.new_role } }
  }

  if (value.action === 'revoke_session') {
    const parameters = value.parameters
    if (!hasExactKeys(parameters, ['management_id']) || !isAdminUuid(parameters.management_id)) return null
    return { action: 'revoke_session', target_user_id: value.target_user_id, expected_target: expected, parameters: { management_id: parameters.management_id } }
  }

  const emptyActions = ['suspend_account', 'disable_account', 'reactivate_account', 'send_password_recovery_email', 'resend_email_verification'] as const
  if (emptyActions.includes(value.action as typeof emptyActions[number]) && hasExactKeys(value.parameters, [])) {
    return { action: value.action as typeof emptyActions[number], target_user_id: value.target_user_id, expected_target: expected, parameters: {} }
  }
  return null
}

export function parseAdminOperationReference(value: unknown): AdminOperationReference | null {
  if (!hasExactKeys(value, ['operation_id', 'expires_at', 'tag'])
    || !isAdminUuid(value.operation_id) || !isTimestamp(value.expires_at)
    || typeof value.tag !== 'string' || !/^[0-9a-f]{64}$/.test(value.tag)) return null
  return { operation_id: value.operation_id.toLowerCase(), expires_at: value.expires_at, tag: value.tag }
}

export function parseAdminOperationReferenceV2(value: unknown): AdminOperationReferenceV2 | null {
  if (!hasExactKeys(value, ['version', 'operation_id', 'expires_at', 'tag']) || value.version !== 2) return null
  const reference = parseAdminOperationReference({
    operation_id: value.operation_id,
    expires_at: value.expires_at,
    tag: value.tag,
  })
  return reference ? { version: 2, ...reference } : null
}

export function parseAdminConfirmationCredentials(value: unknown): AdminConfirmationCredentials | null {
  if (!hasExactKeys(value, ['password', 'totp_code'])
    || typeof value.password !== 'string' || value.password.length < 1 || value.password.length > 1024
    || typeof value.totp_code !== 'string' || !/^\d{6}$/.test(value.totp_code)) return null
  return { password: value.password, totp_code: value.totp_code }
}

export function parseAdminActionProof(value: unknown): AdminActionProof | null {
  if (!hasExactKeys(value, ['proof_id', 'proof_secret', 'expires_at'])
    || !isAdminUuid(value.proof_id) || typeof value.proof_secret !== 'string'
    || value.proof_secret.length < 1 || value.proof_secret.length > 256 || !isTimestamp(value.expires_at)) return null
  return { proof_id: value.proof_id, proof_secret: value.proof_secret, expires_at: value.expires_at }
}

export function parseAdminAccountMutation(
  action: AdminAccountMutationAction,
  targetId: string | undefined,
  value: unknown,
  version?: 2,
) {
  const fields = ['operation_reference', 'expected_target', 'confirmation']
  if (action === 'change_role') fields.push('previous_role', 'new_role')
  if (!hasExactKeys(value, fields)) return null

  const intent = parseAdminMutationIntent({
    action,
    target_user_id: targetId,
    expected_target: value.expected_target,
    parameters: action === 'change_role'
      ? { previous_role: value.previous_role, new_role: value.new_role }
      : {},
  })
  return parseAdminMutationSubmission(intent, value, version)
}

export function parseAdminSessionRevocation(
  targetId: string | undefined,
  managementId: string | undefined,
  value: unknown,
  version?: 2,
) {
  if (!hasExactKeys(value, ['operation_reference', 'expected_target', 'confirmation'])) return null

  const intent = parseAdminMutationIntent({
    action: 'revoke_session',
    target_user_id: targetId,
    expected_target: value.expected_target,
    parameters: { management_id: managementId },
  })
  return parseAdminMutationSubmission(intent, value, version)
}

export function parseAdminEmailMutation(
  action: AdminEmailMutationAction,
  targetId: string | undefined,
  value: unknown,
  version?: 2,
) {
  if (!hasExactKeys(value, ['operation_reference', 'expected_target', 'confirmation'])) return null

  const intent = parseAdminMutationIntent({
    action,
    target_user_id: targetId,
    expected_target: value.expected_target,
    parameters: {},
  })
  return parseAdminMutationSubmission(intent, value, version)
}

function parseAdminMutationSubmission(intent: AdminMutationIntent | null, value: RecordValue, version?: 2) {
  const reference = version === 2
    ? parseAdminOperationReferenceV2(value.operation_reference)
    : parseAdminOperationReference(value.operation_reference)
  const credentials = parseAdminConfirmationCredentials(value.confirmation)
  const normalizedReference = reference && version === 2
    ? { operation_id: reference.operation_id, expires_at: reference.expires_at, tag: reference.tag }
    : reference
  return intent && normalizedReference && credentials
    ? { intent, reference: normalizedReference, credentials }
    : null
}

export function parseAdminMutationResult(value: unknown): AdminMutationResult | null {
  if (!isRecord(value) || !isAdminUuid(value.operation_id)) return null
  if (hasExactKeys(value, ['operation_id', 'outcome']) && value.outcome === 'committed') {
    return { operation_id: value.operation_id, outcome: 'committed' }
  }
  if (hasExactKeys(value, ['operation_id', 'acceptance', 'dispatch_state'])
    && value.acceptance === 'durable' && value.dispatch_state === 'pending') {
    return { operation_id: value.operation_id, acceptance: 'durable', dispatch_state: 'pending' }
  }
  return null
}

type RustMutationErrorCode = Exclude<AdminMutationErrorCode, 'ADMIN_CONFIRMATION_UNAVAILABLE'>

const errorStatuses: Record<RustMutationErrorCode, number> = {
  ADMIN_INVALID_REQUEST: 400, AUTH_REQUIRED: 401, SESSION_EXPIRED: 401, SESSION_REVOKED: 401,
  ADMIN_FORBIDDEN: 403, ADMIN_ASSURANCE_REQUIRED: 403, ADMIN_TARGET_NOT_FOUND: 404,
  ADMIN_SERVICE_UNAVAILABLE: 503,
  ADMIN_INTERNAL_ERROR: 500, ADMIN_CONFIRMATION_FAILED: 403,
  ADMIN_PROOF_INVALID: 403, ADMIN_PROOF_CONSUMED: 409, ADMIN_PROOF_EXPIRED: 410,
  ADMIN_STATE_CONFLICT: 409, ADMIN_OPERATION_CONFLICT: 409, ADMIN_TARGET_INELIGIBLE: 422,
  ADMIN_RATE_LIMITED: 429, ADMIN_OPERATION_UNAVAILABLE: 503, ADMIN_OUTCOME_UNKNOWN: 503,
}
const errorCodes = Object.keys(errorStatuses) as RustMutationErrorCode[]

export function parseAdminMutationError(status: number, value: unknown, operationId?: string): AdminMutationError | null {
  if (!Number.isInteger(status) || !hasExactKeys(value, ['status', 'error']) || value.status !== 'error'
    || !hasExactKeys(value.error, ['code', 'message'], ['operation_id'])) return null
  const error = value.error
  if (typeof error.code !== 'string' || !errorCodes.includes(error.code as RustMutationErrorCode)
    || errorStatuses[error.code as RustMutationErrorCode] !== status || typeof error.message !== 'string') return null
  let safeId: string | undefined
  if (Object.hasOwn(error, 'operation_id')) {
    if (error.code !== 'ADMIN_OUTCOME_UNKNOWN' || !isAdminUuid(error.operation_id)
      || !operationId || error.operation_id !== operationId) return null
    safeId = error.operation_id
  }
  return safeId
    ? { code: error.code as AdminMutationErrorCode, status, operation_id: safeId }
    : { code: error.code as AdminMutationErrorCode, status }
}
