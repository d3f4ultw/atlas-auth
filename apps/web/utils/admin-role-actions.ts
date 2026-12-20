import type { AdminMutationIntent, AdminAssignedRole, AdminTargetStatus } from '~/server/utils/admin-mutation-contract'

export interface AdminRoleActionTarget {
  user_id: string
  assigned_role: AdminAssignedRole
  status: AdminTargetStatus
  email_verified: boolean
  email: string
}

export function getAdminRoleChoices(target: Pick<AdminRoleActionTarget, 'assigned_role' | 'status' | 'email_verified'>): AdminAssignedRole[] {
  if (target.status !== 'active' || !target.email_verified) {
    return target.assigned_role === 'user' ? [] : ['user']
  }

  return (['user', 'support', 'admin'] as const).filter(role => role !== target.assigned_role)
}

export function createAdminRoleChangeIntent(target: AdminRoleActionTarget, newRole: AdminAssignedRole): AdminMutationIntent | null {
  if (newRole === target.assigned_role || !getAdminRoleChoices(target).includes(newRole)) return null

  return {
    action: 'change_role',
    target_user_id: target.user_id,
    expected_target: {
      assigned_role: target.assigned_role,
      status: target.status,
      email_verified: target.email_verified,
      email: target.email,
    },
    parameters: { previous_role: target.assigned_role, new_role: newRole },
  }
}
