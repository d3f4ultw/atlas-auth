import type { AdminEmailMutationAction, AdminExpectedTarget, AdminMutationIntent } from '~/server/utils/admin-mutation-contract'
import type { AdminOperationAction, AdminReads } from './admin-read'

export type AdminEmailActionTarget = Pick<AdminReads['user'],
  'user_id' | 'assigned_role' | 'status' | 'email_verified' | 'email' | 'available_actions'>

const emailActions: readonly AdminEmailMutationAction[] = [
  'send_password_recovery_email',
  'resend_email_verification',
]

export function getAdminEmailActions(
  target: AdminEmailActionTarget,
  actorAvailableOperations: readonly AdminOperationAction[],
): AdminEmailMutationAction[] {
  return emailActions.filter(action => target.available_actions.includes(action)
    && actorAvailableOperations.includes(action)
    && (action !== 'resend_email_verification' || !target.email_verified))
}

export function createAdminEmailIntent(
  target: AdminEmailActionTarget,
  action: AdminEmailMutationAction,
  actorAvailableOperations: readonly AdminOperationAction[],
): AdminMutationIntent | null {
  if (!getAdminEmailActions(target, actorAvailableOperations).includes(action)) return null

  const expectedTarget: AdminExpectedTarget = {
    assigned_role: target.assigned_role,
    status: target.status,
    email_verified: target.email_verified,
    email: target.email,
  }

  return {
    action,
    target_user_id: target.user_id,
    expected_target: expectedTarget,
    parameters: {},
  }
}
