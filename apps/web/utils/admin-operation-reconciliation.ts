import { computed, readonly, shallowRef, type ComputedRef } from 'vue'
import { isAdminOperationId, parseAdminOperationStatus, parseVersionedAdminOperationStatus,
  type AdminOperationPresentationStatus, type AdminOperationStatus } from '../shared/utils/admin-operation-status'
import { parseAdminOperationLedgerPage, type AdminOperationLedgerCursor,
  type AdminOperationLedgerItem } from '../shared/utils/admin-operation-ledger'
import type { AdminOperationAction } from './admin-read'

export interface AdminOperationImpact {
  action: AdminOperationAction
  targetId: string
}

export type AdminOperationPhase = 'submitting' | 'unresolved' | 'resolved'
export interface AdminOperationEntry {
  readonly operation_id: string
  readonly phase: AdminOperationPhase
  readonly status: AdminOperationPresentationStatus
  readonly checking: boolean
  readonly registered_at?: string
  readonly expires_at?: string
  readonly impact?: AdminOperationImpact
}

type LifecycleVersion = 1 | 2
type StoredPendingOperation = { operation_id: string, session_continuity: string }
type ReadFailure = { code: string | null, status: number | undefined }
type DiscoveryState = { loading: boolean, has_more: boolean, complete: boolean, unavailable: boolean }

interface ReconciliationOptions {
  storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>
  fetchStatus: (operationId: string, version: LifecycleVersion, signal: AbortSignal) => Promise<unknown>
  fetchDiscovery?: (cursor: AdminOperationLedgerCursor | null, signal: AbortSignal) => Promise<unknown>
  fetchHistory?: (cursor: AdminOperationLedgerCursor | null, signal: AbortSignal) => Promise<unknown>
  resolveStatus?: (operationId: string, signal: AbortSignal) => Promise<unknown>
  probeUnlistedStatus?: boolean
  notifyRegistrationChange?: () => void
  invalidate: (impact?: AdminOperationImpact) => void
  onSessionLoss: () => Promise<void> | void
  readFailure: (error: unknown) => ReadFailure
  delay?: (ms: number, signal: AbortSignal) => Promise<void>
  readConcurrency?: number
}

export const ADMIN_PENDING_OPERATION_KEY = 'admin-pending-operation'
export const ADMIN_PENDING_OPERATIONS_KEY = 'admin-pending-operations'
export const ADMIN_OPERATION_DISCOVERY_PAGE_SIZE = 50
const MAX_PENDING_OPERATIONS = 16
const MAX_VISIBLE_TERMINAL_OPERATIONS = 8
const MAX_READ_CONCURRENCY = 4
const reconciliationDelays = [0, 300, 900]
const definitiveDenials = new Map([
  ['ADMIN_INVALID_REQUEST', 400], ['AUTH_REQUIRED', 401],
  ['ADMIN_FORBIDDEN', 403], ['ADMIN_ASSURANCE_REQUIRED', 403],
  ['ADMIN_CONFIRMATION_FAILED', 403], ['ADMIN_PROOF_INVALID', 403],
  ['ADMIN_TARGET_NOT_FOUND', 404], ['ADMIN_STATE_CONFLICT', 409],
  ['ADMIN_PROOF_EXPIRED', 410], ['ADMIN_TARGET_INELIGIBLE', 422],
  ['ADMIN_RATE_LIMITED', 429], ['ADMIN_OPERATION_UNAVAILABLE', 503],
])

export function isAdminSessionContinuity(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value)
}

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

function unavailable(operationId: string): AdminOperationPresentationStatus {
  return { operation_id: operationId, outcome: 'unavailable' }
}

function unknown(operationId: string): AdminOperationStatus {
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

function isTerminal(status: AdminOperationPresentationStatus): boolean {
  return status.outcome === 'committed' || status.outcome === 'not_executed'
}

function storedRecord(value: unknown): StoredPendingOperation | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null
  const record = value as Record<string, unknown>
  const keys = Object.keys(record)
  if (keys.length !== 2 || !keys.includes('operation_id') || !keys.includes('session_continuity')
    || !isAdminOperationId(record.operation_id) || !isAdminSessionContinuity(record.session_continuity)) return null
  return { operation_id: record.operation_id, session_continuity: record.session_continuity }
}

function parseStoredList(value: unknown): StoredPendingOperation[] | null {
  if (!Array.isArray(value) || value.length > MAX_PENDING_OPERATIONS) return null
  const records: StoredPendingOperation[] = []
  const seen = new Set<string>()
  for (const candidate of value) {
    const record = storedRecord(candidate)
    if (!record || seen.has(record.operation_id)) return null
    seen.add(record.operation_id)
    records.push(record)
  }
  return records
}

function cursorKey(cursor: AdminOperationLedgerCursor | null): string {
  return cursor ? `${cursor.registered_at}\u0000${cursor.operation_id}` : 'start'
}

export function createAdminOperationReconciliation(options: ReconciliationOptions) {
  type InternalEntry = AdminOperationEntry & { version: LifecycleVersion, checkedRevision: number, locallyPinned: boolean }
  const entryState = shallowRef(new Map<string, InternalEntry>())
  const lastStatus = shallowRef<AdminOperationStatus | null>(null)
  const continuityReady = shallowRef(false)
  const authorityReady = shallowRef(false)
  const discoveryState = shallowRef<DiscoveryState>({ loading: false, has_more: false, complete: false, unavailable: false })
  const visibleOperations: ComputedRef<readonly AdminOperationEntry[]> = computed(() => {
    if (!continuityReady.value || !authorityReady.value) return []
    const all = [...entryState.value.values()]
    const active = all.filter(entry => entry.phase !== 'resolved')
    const terminal = all.filter(entry => entry.phase === 'resolved')
      .sort((left, right) => (right.registered_at ?? '').localeCompare(left.registered_at ?? '')
        || right.operation_id.localeCompare(left.operation_id))
      .slice(0, MAX_VISIBLE_TERMINAL_OPERATIONS)
    return [...active, ...terminal]
      .sort((left, right) => (right.registered_at ?? '').localeCompare(left.registered_at ?? '')
        || right.operation_id.localeCompare(left.operation_id))
      .map(({ operation_id, phase, status, checking, registered_at, expires_at, impact }) => ({
        operation_id, phase, status, checking, registered_at, expires_at, impact,
      }))
  })
  const pending = computed(() => continuityReady.value && authorityReady.value
    ? [...entryState.value.values()].find(entry => entry.phase !== 'resolved')
    ? (() => {
        const entry = [...entryState.value.values()].find(value => value.phase !== 'resolved')!
        return { operationId: entry.operation_id, phase: entry.phase as 'submitting' | 'unresolved' }
      })()
    : null
    : null)
  let sessionContinuity: string | undefined
  let continuityAvailable = false
  let sessionController = new AbortController()
  let scopeController = new AbortController()
  let scopeKey: string | undefined
  let scopeRevision = 0
  const readConcurrency = Math.max(1, Math.min(MAX_READ_CONCURRENCY, options.readConcurrency ?? MAX_READ_CONCURRENCY))
  let activeReads = 0
  const readWaiters: Array<{ signal: AbortSignal, resolve: () => void, reject: (error: unknown) => void, abort: () => void }> = []
  const activeChecks = new Map<string, Promise<AdminOperationPresentationStatus | null>>()
  const activeReconciliations = new Map<string, Promise<AdminOperationPresentationStatus | null>>()
  const invalidatedOperations = new Set<string>()
  const pendingBatchInvalidations = new Set<string>()
  const discoveryChecked = new Set<string>()
  const preparedSummaries = new Set<string>()
  let discoveryCursor: AdminOperationLedgerCursor | null = null
  let discoveryRequest: Promise<void> | undefined
  let discoveryRequestId: symbol | undefined
  let forceDiscoveryPending = false

  function replaceEntry(entry: InternalEntry) {
    const next = new Map(entryState.value)
    next.set(entry.operation_id, entry)
    entryState.value = next
  }

  function removeEntry(operationId: string) {
    if (!entryState.value.has(operationId)) return
    const next = new Map(entryState.value)
    next.delete(operationId)
    entryState.value = next
  }

  function getEntry(operationId: string): InternalEntry | undefined {
    return entryState.value.get(operationId)
  }

  function createEntry(
    operationId: string,
    version: LifecycleVersion,
    values: Partial<Pick<AdminOperationEntry, 'impact' | 'registered_at' | 'expires_at'>> = {},
  ): InternalEntry {
    return {
      operation_id: operationId,
      phase: 'unresolved',
      status: unknown(operationId),
      checking: false,
      version,
      checkedRevision: -1,
      locallyPinned: false,
      ...values,
    }
  }

  function persistPending() {
    if (!continuityAvailable || !sessionContinuity) return
    const records = [...entryState.value.values()]
      .filter(entry => entry.phase !== 'resolved')
      .slice(0, MAX_PENDING_OPERATIONS)
      .map(entry => ({ operation_id: entry.operation_id, session_continuity: sessionContinuity! }))
    const singleLegacyId = [...entryState.value.values()]
      .find(entry => entry.phase !== 'resolved' && entry.version === 1)?.operation_id
    try {
      if (records.length) {
        options.storage.setItem(ADMIN_PENDING_OPERATIONS_KEY, JSON.stringify(records))
        if (records.length === 1 && singleLegacyId === records[0]?.operation_id) {
          options.storage.setItem(ADMIN_PENDING_OPERATION_KEY, JSON.stringify(records[0]))
        } else options.storage.removeItem(ADMIN_PENDING_OPERATION_KEY)
      } else {
        options.storage.removeItem(ADMIN_PENDING_OPERATIONS_KEY)
        options.storage.removeItem(ADMIN_PENDING_OPERATION_KEY)
      }
    } catch {
      // The owned lifecycle remains the recovery authority when browser storage is unavailable
    }
  }

  function addStored(record: StoredPendingOperation) {
    if (record.session_continuity !== sessionContinuity || getEntry(record.operation_id)) return
    replaceEntry({ ...createEntry(record.operation_id, 1), locallyPinned: true })
  }

  function restore() {
    if (!continuityAvailable || !sessionContinuity) return
    try {
      const rawList = options.storage.getItem(ADMIN_PENDING_OPERATIONS_KEY)
      if (rawList !== null) {
        let records: StoredPendingOperation[] | null = null
        try {
          records = parseStoredList(JSON.parse(rawList))
        } catch {
          records = null
        }
        if (records) records.forEach(addStored)
        else options.storage.removeItem(ADMIN_PENDING_OPERATIONS_KEY)
      }
      const legacy = options.storage.getItem(ADMIN_PENDING_OPERATION_KEY)
      if (legacy !== null) {
        let record: StoredPendingOperation | null = null
        try {
          record = storedRecord(JSON.parse(legacy))
        } catch {
          // A UUID-only legacy record has no exact-session authority
        }
        if (record?.session_continuity === sessionContinuity) addStored(record)
        else options.storage.removeItem(ADMIN_PENDING_OPERATION_KEY)
      }
      persistPending()
    } catch {
      // Storage access is optional because server discovery recovers registered IDs
    }
  }

  function wakeReadWaiter() {
    while (activeReads < readConcurrency && readWaiters.length) {
      const waiter = readWaiters.shift()!
      waiter.signal.removeEventListener('abort', waiter.abort)
      if (waiter.signal.aborted) {
        waiter.reject(waiter.signal.reason ?? new DOMException('Aborted', 'AbortError'))
        continue
      }
      activeReads++
      waiter.resolve()
      break
    }
  }

  async function acquireRead(signal: AbortSignal): Promise<() => void> {
    signal.throwIfAborted()
    if (activeReads < readConcurrency) {
      activeReads++
    } else {
      await new Promise<void>((resolve, reject) => {
        const waiter = {
          signal,
          resolve,
          reject,
          abort: () => {
            const index = readWaiters.indexOf(waiter)
            if (index >= 0) readWaiters.splice(index, 1)
            reject(signal.reason ?? new DOMException('Aborted', 'AbortError'))
          },
        }
        readWaiters.push(waiter)
        signal.addEventListener('abort', waiter.abort, { once: true })
      })
    }
    let released = false
    return () => {
      if (released) return
      released = true
      activeReads--
      wakeReadWaiter()
    }
  }

  async function withReadBudget<T>(signal: AbortSignal, request: () => Promise<T>): Promise<T> {
    const release = await acquireRead(signal)
    try {
      signal.throwIfAborted()
      return await request()
    } finally {
      release()
    }
  }

  function linkedSignal() {
    const controller = new AbortController()
    const parents = [sessionController.signal, scopeController.signal]
    const abort = (event: Event) => controller.abort((event.target as AbortSignal).reason)
    for (const parent of parents) {
      if (parent.aborted) controller.abort(parent.reason)
      else parent.addEventListener('abort', abort, { once: true })
    }
    return {
      signal: controller.signal,
      dispose: () => parents.forEach(parent => parent.removeEventListener('abort', abort)),
    }
  }

  function isCurrent(revision: number): boolean {
    return continuityAvailable && Boolean(sessionContinuity) && scopeRevision === revision
      && !sessionController.signal.aborted && !scopeController.signal.aborted
  }

  function invalidateCommitted(entry: InternalEntry, batch: Set<string> | null) {
    if (entry.status.outcome !== 'committed' || invalidatedOperations.has(entry.operation_id)) return
    if (entry.impact) {
      invalidatedOperations.add(entry.operation_id)
      options.invalidate(entry.impact)
    } else if (batch) {
      if (!pendingBatchInvalidations.has(entry.operation_id)) {
        pendingBatchInvalidations.add(entry.operation_id)
        batch.add(entry.operation_id)
      }
    } else if (!pendingBatchInvalidations.has(entry.operation_id)) {
      invalidatedOperations.add(entry.operation_id)
      options.invalidate()
    }
  }

  function flushBatchInvalidations() {
    if (!pendingBatchInvalidations.size) return
    options.invalidate()
    pendingBatchInvalidations.forEach(id => invalidatedOperations.add(id))
    pendingBatchInvalidations.clear()
  }

  function publishStatus(
    operationId: string,
    status: AdminOperationPresentationStatus,
    batch: Set<string> | null = null,
  ): AdminOperationPresentationStatus {
    const current = getEntry(operationId)
    if (!current) return status
    // An optional dispatch read can fail after durable acceptance
    if (current.status.outcome === 'committed' && current.status.dispatch_state
      && (status.outcome !== 'committed' || !status.dispatch_state)) {
      return unavailable(operationId)
    }
    // A status read can complete after the effect publishes its terminal receipt
    if (isTerminal(current.status) && status.outcome !== current.status.outcome) {
      return current.status
    }
    const next: InternalEntry = {
      ...current,
      status,
      phase: isTerminal(status) ? 'resolved' : 'unresolved',
      checking: false,
    }
    replaceEntry(next)
    if (status.outcome !== 'unavailable') lastStatus.value = status
    if (isTerminal(status)) persistPending()
    else persistPending()
    if (status.outcome === 'committed') invalidateCommitted(next, batch)
    return status
  }

  async function handleSessionFailure(error: unknown) {
    const { code, status } = options.readFailure(error)
    if (status !== 401 || (code !== 'SESSION_EXPIRED' && code !== 'SESSION_REVOKED')) return
    clearSession()
    await options.onSessionLoss()
  }

  async function performStatusRead(
    operationId: string,
    version: LifecycleVersion,
    batch: Set<string> | null,
    revision: number,
  ): Promise<AdminOperationPresentationStatus | null> {
    const linked = linkedSignal()
    const entry = getEntry(operationId)
    if (entry) replaceEntry({ ...entry, checking: true })
    try {
      const candidate = await withReadBudget(linked.signal, () => options.fetchStatus(operationId, version, linked.signal))
      linked.signal.throwIfAborted()
      if (!isCurrent(revision)) return null
      const parsed = version === 2
        ? parseVersionedAdminOperationStatus(candidate, operationId)
        : parseAdminOperationStatus(candidate, operationId)
      if (!parsed) {
        const status = entry ? publishStatus(operationId, unavailable(operationId), batch) : unavailable(operationId)
        const latest = getEntry(operationId)
        if (latest) replaceEntry({ ...latest, checkedRevision: revision })
        return status
      }
      if (entry) discoveryChecked.add(operationId)
      const current = getEntry(operationId)
      if (current?.version === 1 && version === 2 && parsed.outcome === 'pending') {
        replaceEntry({ ...current, version: 2 })
      }
      const status = entry ? publishStatus(operationId, parsed, batch) : parsed
      const latest = getEntry(operationId)
      if (latest) replaceEntry({ ...latest, checkedRevision: revision })
      return status
    } catch (error) {
      if (linked.signal.aborted || !isCurrent(revision)) return null
      await handleSessionFailure(error)
      if (!isCurrent(revision)) return null
      const status = entry ? publishStatus(operationId, unavailable(operationId), batch) : unavailable(operationId)
      const latest = getEntry(operationId)
      if (latest) replaceEntry({ ...latest, checkedRevision: revision })
      return status
    } finally {
      linked.dispose()
      if (isCurrent(revision)) {
        const current = getEntry(operationId)
        if (current?.checking) replaceEntry({ ...current, checking: false })
      }
    }
  }

  function readStatusInternal(
    operationId: string,
    batch: Set<string> | null = null,
    versionOverride?: LifecycleVersion,
  ): Promise<AdminOperationPresentationStatus | null> {
    if (!isAdminOperationId(operationId)) return Promise.reject(new TypeError('Invalid administrative operation ID'))
    if (!continuityAvailable || !sessionContinuity) return Promise.reject(new Error('Administrative operation session continuity is unavailable'))
    restore()
    const current = getEntry(operationId)
    const version = versionOverride ?? current?.version ?? 1
    const active = activeChecks.get(operationId)
    if (active) return active
    const revision = scopeRevision
    const request = performStatusRead(operationId, version, batch, revision).finally(() => {
      if (activeChecks.get(operationId) === request) activeChecks.delete(operationId)
    })
    activeChecks.set(operationId, request)
    return request
  }

  function readStatus(operationId: string, version?: 2): Promise<AdminOperationPresentationStatus | null> {
    return readStatusInternal(operationId, null, version)
  }

  async function readHistory(cursor: AdminOperationLedgerCursor | null) {
    const fetchHistory = options.fetchHistory
    if (!fetchHistory || !authorityReady.value || !continuityAvailable) return null
    const revision = scopeRevision
    const linked = linkedSignal()
    try {
      const raw = await withReadBudget(linked.signal, () => fetchHistory(cursor, linked.signal))
      return isCurrent(revision) ? parseAdminOperationLedgerPage(raw) : null
    } catch (error) {
      if (isCurrent(revision)) await handleSessionFailure(error)
      return null
    } finally {
      linked.dispose()
    }
  }

  function updateFromLedger(item: AdminOperationLedgerItem) {
    const current = getEntry(item.operation_id) ?? createEntry(item.operation_id, 2)
    const entry: InternalEntry = { ...current, version: 2, registered_at: item.registered_at, expires_at: item.expires_at }
    if (item.status === 'prepared') {
      preparedSummaries.add(item.operation_id)
      discoveryChecked.add(item.operation_id)
      if (entry.phase === 'unresolved') {
        replaceEntry({
          ...entry,
          status: { operation_id: item.operation_id, outcome: 'pending' },
          checkedRevision: scopeRevision,
        })
        return
      }
    } else if (entry.phase !== 'resolved' && entry.status.outcome === 'pending') {
      // An entry that left the prepared view needs its proof-bearing status
      discoveryChecked.delete(item.operation_id)
    }
    replaceEntry(entry)
  }

  async function discover(force = false): Promise<void> {
    if (force) forceDiscoveryPending = true
    if (!continuityAvailable || !sessionContinuity || !authorityReady.value) return
    if (!options.fetchDiscovery) {
      discoveryState.value = { loading: false, has_more: false, complete: true, unavailable: false }
      return
    }
    restore()
    flushBatchInvalidations()
    if (discoveryRequest) {
      return discoveryRequest.then(() => forceDiscoveryPending ? discover() : undefined)
    }
    if (forceDiscoveryPending) {
      discoveryCursor = null
      preparedSummaries.clear()
      discoveryState.value = { ...discoveryState.value, complete: false, has_more: false, unavailable: false }
      forceDiscoveryPending = false
    }
    if (discoveryState.value.complete) return
    const revision = scopeRevision
    const batchCommitted = new Set<string>()
    const requestId = Symbol()
    discoveryRequestId = requestId
    const request = (async () => {
      discoveryState.value = { ...discoveryState.value, loading: true, unavailable: false }
      const seenCursors = new Set<string>()
      try {
        while (isCurrent(revision)) {
          const cursor = discoveryCursor
          const key = cursorKey(cursor)
          if (seenCursors.has(key)) throw new Error('Repeated administrative operation cursor')
          seenCursors.add(key)
          const linked = linkedSignal()
          let raw: unknown
          try {
            raw = await withReadBudget(linked.signal, () => options.fetchDiscovery!(cursor, linked.signal))
          } finally {
            linked.dispose()
          }
          if (!isCurrent(revision)) return
          const page = parseAdminOperationLedgerPage(raw)
          if (!page) throw new Error('Invalid administrative operation ledger page')
          page.items.forEach(updateFromLedger)
          if (page.items.some(item => item.status === 'prepared')) persistPending()
          discoveryState.value = { ...discoveryState.value, has_more: page.next_cursor !== null }

          const ids = page.items.map(item => item.operation_id)
            .filter(id => !discoveryChecked.has(id) && !activeChecks.has(id))
          await Promise.all(ids.map(id => readStatusForDiscovery(id, batchCommitted, revision)))
          if (!isCurrent(revision)) return
          discoveryCursor = page.next_cursor
          if (!page.next_cursor) {
            discoveryState.value = { ...discoveryState.value, complete: true, has_more: false }
            break
          }
        }

        if (!isCurrent(revision) || !discoveryState.value.complete) return
        const legacyIds = [...entryState.value.values()]
          .filter(entry => entry.version === 1 && !discoveryChecked.has(entry.operation_id))
          .map(entry => entry.operation_id)
        await Promise.all(legacyIds.map(id => readStatusForDiscovery(
          id, batchCommitted, revision, options.probeUnlistedStatus ? 2 : undefined,
        )))
        if (isCurrent(revision) && batchCommitted.size) flushBatchInvalidations()
      } catch (error) {
        if (isCurrent(revision)) {
          discoveryState.value = { ...discoveryState.value, unavailable: true }
          await handleSessionFailure(error)
        }
      } finally {
        if (discoveryRequestId === requestId) {
          discoveryRequestId = undefined
          discoveryRequest = undefined
          discoveryState.value = { ...discoveryState.value, loading: false }
        }
      }
    })()
    discoveryRequest = request
    return request
  }

  async function readStatusForDiscovery(
    operationId: string,
    batch: Set<string>,
    revision: number,
    version?: LifecycleVersion,
  ): Promise<void> {
    if (!isCurrent(revision) || discoveryChecked.has(operationId)) return
    await readStatusInternal(operationId, batch, version)
  }

  function refreshUnresolved(force = false): Promise<void> {
    if (!continuityAvailable || !sessionContinuity || !authorityReady.value) return Promise.resolve()
    flushBatchInvalidations()
    const unresolvedIds = [...entryState.value.values()]
      .filter(entry => entry.phase !== 'resolved' && !preparedSummaries.has(entry.operation_id)
        && (force || entry.checkedRevision !== scopeRevision))
      .map(entry => entry.operation_id)
    return Promise.all(unresolvedIds.map(id => readStatus(id))).then(() => undefined)
  }

  async function performResolution(
    operationId: string,
    revision: number,
  ): Promise<AdminOperationPresentationStatus | null> {
    const current = getEntry(operationId)
    if (!current || current.version !== 2) throw new Error('Administrative operation resolution is unavailable')
    const linked = linkedSignal()
    replaceEntry({ ...current, checking: true })
    try {
      if (!options.resolveStatus) throw new Error('Administrative operation resolution is unavailable')
      const candidate = await withReadBudget(linked.signal, () => options.resolveStatus!(operationId, linked.signal))
      linked.signal.throwIfAborted()
      if (!isCurrent(revision)) return null
      const parsed = parseVersionedAdminOperationStatus(candidate, operationId)
      if (!parsed) return performStatusRead(operationId, 2, null, revision)
      discoveryChecked.add(operationId)
      return publishStatus(operationId, parsed)
    } catch (error) {
      if (linked.signal.aborted || !isCurrent(revision)) return null
      await handleSessionFailure(error)
      if (!isCurrent(revision)) return null
      // An ambiguous resolver result is checked with the original owned ID
      return performStatusRead(operationId, 2, null, revision)
    } finally {
      linked.dispose()
      if (isCurrent(revision)) {
        const latest = getEntry(operationId)
        if (latest?.checking) replaceEntry({ ...latest, checking: false })
      }
    }
  }

  function resolve(operationId: string): Promise<AdminOperationPresentationStatus | null> {
    if (!isAdminOperationId(operationId)) return Promise.reject(new TypeError('Invalid administrative operation ID'))
    if (!continuityAvailable || !sessionContinuity || !authorityReady.value) return Promise.reject(new Error('Administrative operation session continuity is unavailable'))
    const current = getEntry(operationId)
    if (!current || current.version !== 2) return Promise.reject(new Error('Administrative operation resolution is unavailable'))
    if (current.phase === 'resolved') return Promise.resolve(current.status)
    const existing = activeChecks.get(operationId)
    if (existing) return existing
    const revision = scopeRevision
    const request = performResolution(operationId, revision).then((outcome) => {
      if (outcome && isTerminal(outcome)) options.notifyRegistrationChange?.()
      return outcome
    }).finally(() => {
      if (activeChecks.get(operationId) === request) activeChecks.delete(operationId)
    })
    activeChecks.set(operationId, request)
    return request
  }

  function reconcileOne(operationId: string): Promise<AdminOperationPresentationStatus | null> {
    const existing = activeReconciliations.get(operationId)
    if (existing) return existing
    const revision = scopeRevision
    const delay = options.delay ?? wait
    const request = (async () => {
      for (const interval of reconciliationDelays) {
        await delay(interval, scopeController.signal)
        if (!isCurrent(revision)) return null
        const current = getEntry(operationId)
        if (!current || current.phase === 'resolved') return current?.status ?? null
        const status = await readStatus(operationId)
        if (!status || !isCurrent(revision)) return null
        if (isTerminal(status)) return status
        if (status.outcome === 'unavailable') return status
      }
      return getEntry(operationId)?.status ?? null
    })().finally(() => {
      if (activeReconciliations.get(operationId) === request) activeReconciliations.delete(operationId)
    })
    activeReconciliations.set(operationId, request)
    return request
  }

  function reconcile(operationId?: string): Promise<AdminOperationPresentationStatus | null> {
    restore()
    if (!continuityAvailable || !sessionContinuity) return Promise.resolve(null)
    if (operationId) return reconcileOne(operationId)
    const unresolvedIds = [...entryState.value.values()]
      .filter(entry => entry.phase !== 'resolved')
      .map(entry => entry.operation_id)
    if (!unresolvedIds.length) return Promise.resolve(null)
    if (unresolvedIds.length === 1) return reconcileOne(unresolvedIds[0]!)
    return Promise.all(unresolvedIds.map(reconcileOne)).then(results => results.at(-1) ?? null)
  }

  function markSubmitted(operationId: string, impact: AdminOperationImpact, version: LifecycleVersion) {
    const unresolved = [...entryState.value.values()].filter(entry => entry.phase !== 'resolved')
    if (version === 1 && unresolved.length) throw new Error('An administrative operation is unresolved')
    if (version === 2 && unresolved.some(entry => entry.version === 1)) {
      throw new Error('A legacy administrative operation is unresolved')
    }
    const existing = getEntry(operationId)
    if (existing?.phase === 'submitting') throw new Error('This administrative operation is already being submitted')
    if (existing?.phase === 'unresolved' && (existing.version !== 2 || existing.locallyPinned)) {
      throw new Error('This administrative operation is unresolved')
    }
    if (existing?.phase === 'resolved') throw new Error('An operation ID cannot be submitted twice')
    const current = existing ?? createEntry(operationId, version)
    replaceEntry({ ...current, phase: 'submitting', status: unknown(operationId), checking: false, impact: { ...impact }, version, locallyPinned: true })
    persistPending()
  }

  function finishSubmission(operationId: string, status: AdminOperationStatus): AdminOperationStatus {
    const current = getEntry(operationId)?.status
    // An effect receipt can arrive after C08 has settled the outcome or reported mail dispatch
    if (current?.outcome === 'not_executed'
      || (current?.outcome === 'committed' && (status.outcome !== 'committed' || current.dispatch_state))) {
      return current
    }
    publishStatus(operationId, status)
    return status
  }

  function preserveSubmitted(operationId: string, continuity: string | undefined) {
    if (!continuityAvailable || !continuity || sessionContinuity !== continuity) return
    const current = getEntry(operationId)
    if (current?.phase === 'submitting') publishStatus(operationId, unknown(operationId))
  }

  async function submit(
    operationId: string,
    affected: AdminOperationImpact,
    send: () => Promise<unknown>,
    version: LifecycleVersion = 1,
  ): Promise<AdminOperationStatus> {
    if (!isAdminOperationId(operationId)) throw new TypeError('Invalid administrative operation ID')
    if (!continuityAvailable || !sessionContinuity) throw new Error('Administrative operation session continuity is unavailable')
    restore()
    const submittingContinuity = sessionContinuity
    markSubmitted(operationId, affected, version)
    if (version === 2) options.notifyRegistrationChange?.()
    const revision = scopeRevision
    let receipt: AdminOperationStatus | null
    try {
      receipt = parseReceipt(await send(), operationId)
    } catch (error) {
      if (!isCurrent(revision)) {
        preserveSubmitted(operationId, submittingContinuity)
        return unknown(operationId)
      }
      const failure = options.readFailure(error)
      await handleSessionFailure(error)
      if (!isCurrent(revision)) {
        preserveSubmitted(operationId, submittingContinuity)
        return unknown(operationId)
      }
      const confirmationUnavailable = failure.code === 'ADMIN_CONFIRMATION_UNAVAILABLE'
        && (failure.status === 502 || failure.status === 503)
      const definitive = Boolean(failure.code && failure.status !== undefined
        && definitiveDenials.get(failure.code) === failure.status)
      if (version === 2) {
        const status = finishSubmission(operationId, unknown(operationId))
        void reconcileOne(operationId)
        if (confirmationUnavailable || definitive) throw error
        return status
      }
      if (confirmationUnavailable || definitive) {
        removeEntry(operationId)
        persistPending()
        throw error
      }
      publishStatus(operationId, unknown(operationId))
      void reconcileOne(operationId)
      return unknown(operationId)
    } finally {
      if (version === 2) options.notifyRegistrationChange?.()
    }
    if (!isCurrent(revision)) {
      preserveSubmitted(operationId, submittingContinuity)
      return unknown(operationId)
    }
    if (receipt) return finishSubmission(operationId, receipt)
    const status = finishSubmission(operationId, unknown(operationId))
    void reconcileOne(operationId)
    return status
  }

  async function retryStatus(operationId: string): Promise<AdminOperationPresentationStatus | null> {
    return readStatus(operationId)
  }

  function abortOutstanding() {
    scopeController.abort()
    scopeController = new AbortController()
    scopeRevision++
    activeChecks.clear()
    activeReconciliations.clear()
    discoveryRequest = undefined
    discoveryRequestId = undefined
    for (const entry of entryState.value.values()) {
      if (entry.checking) replaceEntry({ ...entry, checking: false })
    }
    discoveryState.value = { ...discoveryState.value, loading: false }
  }

  function setAuthorityScope(nextScope: string | number | undefined) {
    const normalized = nextScope === undefined ? undefined : String(nextScope)
    authorityReady.value = normalized !== undefined
    if (normalized === scopeKey) return
    scopeKey = normalized
    abortOutstanding()
  }

  function clearSession() {
    sessionController.abort()
    sessionController = new AbortController()
    abortOutstanding()
    sessionContinuity = undefined
    continuityAvailable = false
    continuityReady.value = false
    authorityReady.value = false
    entryState.value = new Map()
    lastStatus.value = null
    discoveryCursor = null
    discoveryChecked.clear()
    preparedSummaries.clear()
    invalidatedOperations.clear()
    pendingBatchInvalidations.clear()
    forceDiscoveryPending = false
    discoveryState.value = { loading: false, has_more: false, complete: false, unavailable: false }
    try {
      options.storage.removeItem(ADMIN_PENDING_OPERATION_KEY)
      options.storage.removeItem(ADMIN_PENDING_OPERATIONS_KEY)
    } catch {
      // A session replacement still clears all in-memory authority
    }
  }

  function setSessionContinuity(marker: string | undefined) {
    const nextContinuity = isAdminSessionContinuity(marker) ? marker : undefined
    if (!nextContinuity) {
      continuityAvailable = false
      continuityReady.value = false
      abortOutstanding()
      return
    }
    if (sessionContinuity && nextContinuity !== sessionContinuity) clearSession()
    sessionContinuity = nextContinuity
    continuityAvailable = true
    continuityReady.value = true
    for (const entry of entryState.value.values()) {
      if (entry.phase === 'submitting') replaceEntry({ ...entry, phase: 'unresolved', status: unknown(entry.operation_id), checking: false })
    }
    restore()
  }

  return {
    operations: readonly(visibleOperations),
    pending: readonly(pending),
    lastStatus: readonly(lastStatus),
    discovery: readonly(discoveryState),
    restore,
    setSessionContinuity,
    setAuthorityScope,
    clearSession,
    submit,
    reconcile,
    discover,
    resolve,
    readStatus,
    readHistory,
    retryStatus,
    refreshUnresolved,
  }
}
