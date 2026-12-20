import type { AdminContext } from './admin-read'
import { isAdminSessionContinuity } from './admin-operation-reconciliation'

interface AdminAuthSessionView {
  user?: { id?: unknown }
  adminSessionContinuity?: unknown
}

type AdminConfirmationContext = Omit<Readonly<AdminContext>, 'capabilities' | 'available_operations'> & {
  capabilities: readonly AdminContext['capabilities'][number][]
  available_operations: readonly AdminContext['available_operations'][number][]
}

export function getAdminConfirmationAuthoritySignature(
  authStatus: string,
  authSession: unknown,
  context: AdminConfirmationContext | null,
): string | null {
  const session = authSession as AdminAuthSessionView | null
  const userId = session?.user?.id
  const continuity = session?.adminSessionContinuity
  if (authStatus !== 'authenticated' || typeof userId !== 'string'
    || !isAdminSessionContinuity(continuity) || !context || context.actor_user_id !== userId) return null

  return JSON.stringify({
    userId,
    continuity,
    actorUserId: context.actor_user_id,
    assignedRole: context.assigned_role,
    effectiveRole: context.effective_role,
    accountEligible: context.account_eligible,
    sessionAssurance: context.session_assurance,
    capabilities: [...context.capabilities].sort(),
    availableOperations: [...context.available_operations].sort(),
  })
}
