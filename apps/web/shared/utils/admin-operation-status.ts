export type AdminOperationStatus =
  | { readonly operation_id: string; readonly outcome: 'unknown' }
  | { readonly operation_id: string; readonly outcome: 'committed'; readonly dispatch_state?: 'pending' | 'submitted' | 'failed' | 'dispatch_unknown' | 'cancelled' }

export function isAdminOperationId(value: unknown): value is string {
  return typeof value === 'string' && value === value.toLowerCase() && value !== '00000000-0000-0000-0000-000000000000'
    && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
}

export function parseAdminOperationStatus(value: unknown, expectedId: string): AdminOperationStatus | null {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !isAdminOperationId(expectedId)) return null
  const status = value as Record<string, unknown>
  const keys = Object.keys(status)
  if (!keys.every(key => ['operation_id', 'outcome', 'dispatch_state'].includes(key))
    || !keys.includes('operation_id') || !keys.includes('outcome')
    || status.operation_id !== expectedId
    || (status.outcome !== 'committed' && status.outcome !== 'unknown')) return null
  if (Object.hasOwn(status, 'dispatch_state')
    && status.dispatch_state !== 'pending' && status.dispatch_state !== 'submitted' && status.dispatch_state !== 'failed'
    && status.dispatch_state !== 'dispatch_unknown' && status.dispatch_state !== 'cancelled') return null
  if (status.outcome === 'unknown' && Object.hasOwn(status, 'dispatch_state')) return null
  return status as unknown as AdminOperationStatus
}
