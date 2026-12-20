import type { AdminAccountMutationAction, AdminMutationIntent, AdminTargetStatus } from '~/server/utils/admin-mutation-contract'
import type { AdminOperationAction, AdminReads } from './admin-read'

export type AdminAccountStateAction = Exclude<AdminAccountMutationAction, 'change_role'>

export type AdminAccountActionTarget = Pick<AdminReads['user'],
  'user_id' | 'assigned_role' | 'status' | 'email_verified' | 'email' | 'available_actions'>

const statusTransitions: Record<AdminAccountStateAction, readonly AdminTargetStatus[]> = {
  suspend_account: ['active'],
  disable_account: ['active'],
  reactivate_account: ['disabled', 'suspended'],
}

const accountStateActions: AdminAccountStateAction[] = [
  'suspend_account',
  'disable_account',
  'reactivate_account',
]

export function getAdminAccountStateActions(
  target: AdminAccountActionTarget,
  actorAvailableOperations: readonly AdminOperationAction[],
): AdminAccountStateAction[] {
  return accountStateActions.filter(action => statusTransitions[action].includes(target.status)
    && target.available_actions.includes(action)
    && actorAvailableOperations.includes(action))
}

export function createAdminAccountStateIntent(
  target: AdminAccountActionTarget,
  action: AdminAccountStateAction,
  actorAvailableOperations: readonly AdminOperationAction[],
): AdminMutationIntent | null {
  if (!getAdminAccountStateActions(target, actorAvailableOperations).includes(action)) return null

  return {
    action,
    target_user_id: target.user_id,
    expected_target: {
      assigned_role: target.assigned_role,
      status: target.status,
      email_verified: target.email_verified,
      email: target.email,
    },
    parameters: {},
  }
}
