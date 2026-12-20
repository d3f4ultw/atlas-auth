import {
  parseAdminConfirmationCredentials,
  parseAdminMutationIntent,
  parseAdminOperationReference,
  type AdminConfirmationCredentials,
  type AdminMutationIntent,
} from '../server/utils/admin-mutation-contract'
import type { AdminOperationStatus } from '../shared/utils/admin-operation-status'
import { parseAdminRegisteredOperationReference } from '../shared/utils/admin-operation-ledger'
import type { AdminOperationImpact } from './admin-operation-reconciliation'

interface RequestOptions {
  method: 'POST' | 'PATCH'
  body: object
  retry: 0
  cache: 'no-store'
  signal?: AbortSignal
}

type Transport = (path: string, options: RequestOptions) => Promise<unknown>
interface Coordinator {
  submit: (operationId: string, impact: AdminOperationImpact, send: () => Promise<unknown>, version?: 1 | 2) => Promise<AdminOperationStatus>
  discover?: (force?: boolean) => Promise<void>
}

export interface AdminActionSubmissionOptions {
  lifecycleVersion?: 2
}

function mayHaveRegisteredOperation(error: unknown): boolean {
  const failure = error as { statusCode?: number, status?: number } | null
  const status = failure?.statusCode ?? failure?.status
  return status === undefined || status >= 500
}

const actionRoutes = {
  change_role: 'role',
  suspend_account: 'suspend',
  disable_account: 'disable',
  reactivate_account: 'reactivate',
  send_password_recovery_email: 'password-recovery',
  resend_email_verification: 'email-verification',
} as const

export function snapshotAdminMutationIntent(intent: AdminMutationIntent): AdminMutationIntent {
  const snapshot = parseAdminMutationIntent(intent)
  if (!snapshot) throw new TypeError('Invalid administrative intent')
  return snapshot
}

export function adminActionErrorMessage(error: unknown) {
  const failure = error as { statusCode?: number, statusMessage?: string, data?: { statusMessage?: string, error?: string } } | null
  const code = failure?.statusMessage ?? failure?.data?.statusMessage ?? failure?.data?.error
  switch (code) {
    case 'ADMIN_CONFIRMATION_FAILED': return 'factors'
    case 'ADMIN_ASSURANCE_REQUIRED': return 'assurance'
    case 'ADMIN_STATE_CONFLICT':
    case 'ADMIN_TARGET_NOT_FOUND': return 'stale'
    case 'ADMIN_OPERATION_CONFLICT': return 'conflict'
    case 'ADMIN_TARGET_INELIGIBLE': return 'ineligible'
    case 'ADMIN_RATE_LIMITED': return 'throttled'
    case 'ADMIN_PROOF_INVALID':
    case 'ADMIN_PROOF_CONSUMED':
    case 'ADMIN_PROOF_EXPIRED': return 'expired'
    case 'AUTH_REQUIRED':
    case 'SESSION_EXPIRED':
    case 'SESSION_REVOKED':
    case 'ADMIN_FORBIDDEN': return 'denied'
    default: return 'unavailable'
  }
}

export async function submitAdminAction(
  intent: AdminMutationIntent,
  credentials: AdminConfirmationCredentials,
  signal: AbortSignal,
  onDispatch: () => void,
  transport: Transport,
  coordinator: Coordinator,
  submissionOptions: AdminActionSubmissionOptions = {},
): Promise<AdminOperationStatus> {
  signal.throwIfAborted()
  const snapshot = snapshotAdminMutationIntent(intent)
  const confirmation = parseAdminConfirmationCredentials(credentials)
  if (!confirmation) throw new TypeError('Invalid administrative confirmation factors')
  const lifecycleVersion = submissionOptions.lifecycleVersion
  try {
    const options = { cache: 'no-store', retry: 0 } as const
    let response: unknown
    try {
      response = await transport('/api/bff/admin/operation-references' + (lifecycleVersion === 2 ? '?version=2' : ''), {
        ...options, method: 'POST', body: snapshot, signal,
      })
    } catch (error) {
      if (lifecycleVersion === 2 && (signal.aborted || mayHaveRegisteredOperation(error))) {
        void coordinator.discover?.(true)
      }
      throw error
    }
    if (signal.aborted) {
      if (lifecycleVersion === 2) void coordinator.discover?.(true)
      signal.throwIfAborted()
    }
    const reference = lifecycleVersion === 2
      ? parseAdminRegisteredOperationReference(response)
      : parseAdminOperationReference(response)
    if (!reference) {
      if (lifecycleVersion === 2) void coordinator.discover?.(true)
      throw new Error('Invalid administrative operation reference')
    }
    const { action, target_user_id: targetId, expected_target } = snapshot
    const route = action === 'revoke_session'
      ? `sessions/${snapshot.parameters.management_id}/revoke`
      : actionRoutes[action]
    const body = { operation_reference: reference, expected_target, confirmation }
    const effectBody = action === 'change_role' ? { ...body, ...snapshot.parameters } : body
    const routePath = `/api/bff/admin/users/${targetId}/${route}` + (lifecycleVersion === 2 ? '?version=2' : '')
    return await coordinator.submit(reference.operation_id, { action, targetId }, () => {
      onDispatch()
      // After dispatch the reconciliation owner must observe the original outcome
      return transport(routePath, {
        ...options, method: action === 'change_role' ? 'PATCH' : 'POST', body: effectBody,
      })
    }, lifecycleVersion ?? 1)
  } finally {
    confirmation.password = ''
    confirmation.totp_code = ''
  }
}
