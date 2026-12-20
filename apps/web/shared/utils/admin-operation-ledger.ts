import { isAdminOperationId } from './admin-operation-status'

export interface AdminRegisteredOperationReference {
  readonly version: 2
  readonly operation_id: string
  readonly expires_at: string
  readonly tag: string
}

export interface AdminOperationLedgerCursor {
  readonly registered_at: string
  readonly operation_id: string
}

export interface AdminOperationLedgerItem extends AdminOperationLedgerCursor {
  readonly status: 'registered' | 'prepared'
  readonly expires_at: string
}

export interface AdminOperationLedgerPage {
  readonly items: readonly AdminOperationLedgerItem[]
  readonly next_cursor: AdminOperationLedgerCursor | null
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key))
}

function isTimestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value)) return false
  const parsed = Date.parse(value)
  return Number.isFinite(parsed) && new Date(parsed).toISOString().slice(0, 19) === value.slice(0, 19)
}

export function parseAdminRegisteredOperationReference(value: unknown): AdminRegisteredOperationReference | null {
  if (!isRecord(value) || !hasExactKeys(value, ['version', 'operation_id', 'expires_at', 'tag'])
    || value.version !== 2 || !isAdminOperationId(value.operation_id) || !isTimestamp(value.expires_at)
    || typeof value.tag !== 'string' || !/^[0-9a-f]{64}$/.test(value.tag)) return null
  return value as unknown as AdminRegisteredOperationReference
}

function parseCursor(value: unknown): AdminOperationLedgerCursor | null {
  if (!isRecord(value) || !hasExactKeys(value, ['registered_at', 'operation_id'])
    || !isTimestamp(value.registered_at) || !isAdminOperationId(value.operation_id)) return null
  return value as unknown as AdminOperationLedgerCursor
}

export function parseAdminOperationLedgerPage(value: unknown): AdminOperationLedgerPage | null {
  if (!isRecord(value) || !hasExactKeys(value, ['items', 'next_cursor'])
    || !Array.isArray(value.items) || value.items.length > 100) return null
  const items: AdminOperationLedgerItem[] = []
  for (const candidate of value.items) {
    if (!isRecord(candidate) || !hasExactKeys(candidate, ['operation_id', 'status', 'registered_at', 'expires_at'])
      || !isAdminOperationId(candidate.operation_id)
      || (candidate.status !== 'registered' && candidate.status !== 'prepared')
      || !isTimestamp(candidate.registered_at) || !isTimestamp(candidate.expires_at)) return null
    items.push(candidate as unknown as AdminOperationLedgerItem)
  }
  const nextCursor = value.next_cursor === null ? null : parseCursor(value.next_cursor)
  if (value.next_cursor !== null && !nextCursor) return null
  return { items, next_cursor: nextCursor }
}
