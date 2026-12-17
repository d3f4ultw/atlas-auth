import { readonly, shallowRef } from 'vue'
import { isAdminOperationId, parseAdminOperationStatus, type AdminOperationStatus } from '../shared/utils/admin-operation-status'
import type { AdminOperationAction } from './admin-read'

export interface AdminOperationImpact {
  action: AdminOperationAction
  targetId: string
}

type PendingOperation = { operationId: string, phase: 'submitting' | 'unresolved' }
type StoredPendingOperation = { operation_id: string, session_continuity: string }
type ReadFailure = { code: string | null, status: number | undefined }

interface ReconciliationOptions {
  storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>
  fetchStatus: (operationId: string, signal: AbortSignal) => Promise<unknown>
  invalidate: (impact?: AdminOperationImpact) => void
  onSessionLoss: () => Promise<void> | void
  readFailure: (error: unknown) => ReadFailure
  delay?: (ms: number, signal: AbortSignal) => Promise<void>
}

export const ADMIN_PENDING_OPERATION_KEY = 'admin-pending-operation'
export function isAdminSessionContinuity(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value)
}
const reconciliationDelays = [0, 300, 900]
const definitiveDenials = new Map([
  ['ADMIN_INVALID_REQUEST', 400], ['AUTH_REQUIRED', 401],
  ['ADMIN_FORBIDDEN', 403], ['ADMIN_ASSURANCE_REQUIRED', 403],
  ['ADMIN_CONFIRMATION_FAILED', 403], ['ADMIN_PROOF_INVALID', 403],
  ['ADMIN_TARGET_NOT_FOUND', 404], ['ADMIN_STATE_CONFLICT', 409],
  ['ADMIN_PROOF_EXPIRED', 410], ['ADMIN_TARGET_INELIGIBLE', 422],
  ['ADMIN_RATE_LIMITED', 429], ['ADMIN_OPERATION_UNAVAILABLE', 503],
])

function wait(ms: number, signal: AbortSignal): Promise<void> {
  if (!ms || signal.aborted) return Promise.resolve()
  return new Promise(resolve => {
    const timer = setTimeout(finish, ms)
    function finish() {
      clearTimeout(timer)
      signal.removeEventListener('abort', finish)
      resolve()
    }
    signal.addEventListener('abort', finish, { once: true })
  })
}

function unverified(operationId: string): AdminOperationStatus {
  return { operation_id: operationId, outcome: 'unknown' }
}

function parseReceipt(value: unknown, operationId: string): AdminOperationStatus | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const receipt = value as Record<string, unknown>
  if (receipt.operation_id !== operationId) return null
  const fields = Object.keys(receipt)
  if (fields.length === 2 && receipt.outcome === 'committed') {
    return { operation_id: operationId, outcome: 'committed' }
  }
  if (fields.length === 3 && receipt.acceptance === 'durable' && receipt.dispatch_state === 'pending') {
    return { operation_id: operationId, outcome: 'committed', dispatch_state: 'pending' }
  }
  return null
}

export function createAdminOperationReconciliation(options: ReconciliationOptions) {
  const pending = shallowRef<PendingOperation | null>(null)
  const lastStatus = shallowRef<AdminOperationStatus | null>(null)
  let impact: AdminOperationImpact | undefined
  let session = new AbortController()
  let reconciliation: Promise<AdminOperationStatus | null> | undefined
  let sessionContinuity: string | undefined
  let continuityAvailable = false

  function clearPending() {
    try {
      options.storage.removeItem(ADMIN_PENDING_OPERATION_KEY)
    } catch {
      // Storage failure cannot turn a confirmed status into uncertainty
    }
    impact = undefined
    pending.value = null
  }

  function clearSession() {
    session.abort()
    session = new AbortController()
    reconciliation = undefined
    sessionContinuity = undefined
    continuityAvailable = false
    clearPending()
    lastStatus.value = null
  }

  function restore() {
    // An absent marker means authentication is still unresolved
    if (!continuityAvailable || !sessionContinuity) return
    if (pending.value) return
    let operationId: string | null
    try {
      operationId = options.storage.getItem(ADMIN_PENDING_OPERATION_KEY)
    } catch {
      return
    }
    if (operationId !== null) {
      let record: StoredPendingOperation | null = null
      try {
        const parsed: unknown = JSON.parse(operationId)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const value = parsed as Record<string, unknown>
          const keys = Object.keys(value)
          if (keys.length === 2 && keys.includes('operation_id') && keys.includes('session_continuity')
            && isAdminOperationId(value.operation_id)
            && isAdminSessionContinuity(value.session_continuity)) {
            record = { operation_id: value.operation_id, session_continuity: value.session_continuity }
          }
        }
      } catch {
        // Legacy UUID-only records have no session authority
      }
      if (record && record.session_continuity === sessionContinuity) {
        pending.value = { operationId: record.operation_id, phase: 'unresolved' }
      } else {
        // A replacement session must never inherit or replay another session's lock
        clearPending()
      }
    }
  }

  function setSessionContinuity(marker: string | undefined) {
    const nextContinuity = isAdminSessionContinuity(marker) ? marker : undefined
    if (!nextContinuity) {
      continuityAvailable = false
      return
    }
    if (sessionContinuity && nextContinuity !== sessionContinuity) clearSession()
    sessionContinuity = nextContinuity
    continuityAvailable = true
    restore()
  }

  function publish(status: AdminOperationStatus): AdminOperationStatus {
    lastStatus.value = status
    if (status.outcome === 'committed') {
      const committedImpact = impact
      clearPending()
      options.invalidate(committedImpact)
    }
    return status
  }

  function markUnresolved(operationId: string): AdminOperationStatus {
    pending.value = { operationId, phase: 'unresolved' }
    const status = unverified(operationId)
    return continuityAvailable ? publish(status) : status
  }

  async function onSessionFailure({ code, status }: ReadFailure) {
    if (status !== 401 || (code !== 'SESSION_EXPIRED' && code !== 'SESSION_REVOKED')) return
    clearSession()
    await options.onSessionLoss()
  }

  async function readStatus(operationId: string): Promise<AdminOperationStatus> {
    if (!isAdminOperationId(operationId)) throw new TypeError('Invalid administrative operation ID')
    if (!continuityAvailable || !sessionContinuity) throw new Error('Administrative operation session continuity is unavailable')
    restore()
    const { signal } = session
    try {
      const candidate = await options.fetchStatus(operationId, signal)
      signal.throwIfAborted()
      if (!continuityAvailable) throw new Error('Administrative operation session continuity is unavailable')
      const status = parseAdminOperationStatus(candidate, operationId)
      if (!status) throw new Error('Invalid administrative operation status')
      if (status.outcome === 'committed' && pending.value?.operationId === operationId && pending.value.phase === 'unresolved') {
        return publish(status)
      }
      return status
    } catch (error) {
      if (!continuityAvailable) throw error
      if (!signal.aborted) await onSessionFailure(options.readFailure(error))
      throw error
    }
  }

  async function submit(operationId: string, affected: AdminOperationImpact, send: () => Promise<unknown>) {
    if (!isAdminOperationId(operationId)) throw new TypeError('Invalid administrative operation ID')
    if (!continuityAvailable || !sessionContinuity) throw new Error('Administrative operation session continuity is unavailable')
    restore()
    if (pending.value) throw new Error('An administrative operation is unresolved')
    const { signal } = session
    // Persist the operation ID with its opaque session binding before sending
    const record: StoredPendingOperation = { operation_id: operationId, session_continuity: sessionContinuity }
    options.storage.setItem(ADMIN_PENDING_OPERATION_KEY, JSON.stringify(record))
    impact = { ...affected }
    pending.value = { operationId, phase: 'submitting' }
    lastStatus.value = null
    let receipt: AdminOperationStatus | null
    try {
      receipt = parseReceipt(await send(), operationId)
    } catch (error) {
      signal.throwIfAborted()
      if (!continuityAvailable) return markUnresolved(operationId)
      const failure = options.readFailure(error)
      await onSessionFailure(failure)
      signal.throwIfAborted()
      if (!continuityAvailable) return markUnresolved(operationId)
      const confirmationUnavailable = failure.code === 'ADMIN_CONFIRMATION_UNAVAILABLE'
        && (failure.status === 502 || failure.status === 503)
      if (confirmationUnavailable || (failure.code && failure.status !== undefined && definitiveDenials.get(failure.code) === failure.status)) {
        clearPending()
        throw error
      }
      receipt = null
    }
    signal.throwIfAborted()
    if (continuityAvailable && receipt) return publish(receipt)
    return markUnresolved(operationId)
  }

  function reconcile(): Promise<AdminOperationStatus | null> {
    if (!continuityAvailable || !sessionContinuity) return Promise.resolve(null)
    restore()
    if (reconciliation) return reconciliation
    if (pending.value?.phase !== 'unresolved') return Promise.resolve(null)
    const { operationId } = pending.value
    const { signal } = session
    const delay = options.delay ?? wait
    async function resolvePending() {
      for (const interval of reconciliationDelays) {
        await delay(interval, signal)
        if (signal.aborted || !continuityAvailable) return null
        if (pending.value?.operationId !== operationId) {
          return lastStatus.value?.operation_id === operationId ? lastStatus.value : null
        }
        try {
          const status = await readStatus(operationId)
          if (signal.aborted || !continuityAvailable) return null
          if (status.outcome === 'committed') return status
        } catch (error) {
          if (signal.aborted || !continuityAvailable) return null
          const { status } = options.readFailure(error)
          if (status === 401 || status === 403) break
        }
      }
      return signal.aborted || !continuityAvailable || pending.value?.operationId !== operationId ? null : publish(unverified(operationId))
    }
    const request = resolvePending().finally(() => {
      if (reconciliation === request) reconciliation = undefined
    })
    reconciliation = request
    return request
  }

  return { pending: readonly(pending), lastStatus: readonly(lastStatus), restore, setSessionContinuity, clearSession, submit, reconcile, readStatus }
}
