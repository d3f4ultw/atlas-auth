import assert from 'node:assert/strict'
import test from 'node:test'
import {
  ADMIN_PENDING_OPERATION_KEY,
  ADMIN_PENDING_OPERATIONS_KEY,
  createAdminOperationReconciliation,
  type AdminOperationImpact,
} from '../../utils/admin-operation-reconciliation'
import type { AdminOperationLedgerCursor, AdminOperationLedgerItem } from '../../shared/utils/admin-operation-ledger'

const continuity = 'A'.repeat(43)
const operationId = '00000000-0000-4000-8000-000000000001'
const secondId = '00000000-0000-4000-8000-000000000002'
const thirdId = '00000000-0000-4000-8000-000000000003'
const impact: AdminOperationImpact = { action: 'change_role', targetId: '00000000-0000-4000-8000-000000000100' }
const otherImpact: AdminOperationImpact = { action: 'suspend_account', targetId: '00000000-0000-4000-8000-000000000101' }
const committed = (id: string) => ({ operation_id: id, outcome: 'committed' as const })
const unknown = (id: string) => ({ operation_id: id, outcome: 'unknown' as const })
const pending = (id: string) => ({ operation_id: id, outcome: 'pending' as const })
const registered = (id: string, second: number): AdminOperationLedgerItem => ({
  operation_id: id,
  status: 'registered',
  registered_at: `2026-12-17T12:00:${String(second).padStart(2, '0')}Z`,
  expires_at: '2026-12-17T12:05:00Z',
})

type FixtureInput = {
  fetchStatus?: (id: string, version: 1 | 2, signal: AbortSignal) => Promise<unknown>
  fetchDiscovery?: (cursor: AdminOperationLedgerCursor | null, signal: AbortSignal) => Promise<unknown>
  resolveStatus?: (id: string, signal: AbortSignal) => Promise<unknown>
  storage?: {
    getItem: (key: string) => string | null
    setItem: (key: string, value: string) => void
    removeItem: (key: string) => void
  }
  delay?: (ms: number, signal: AbortSignal) => Promise<void>
  readConcurrency?: number
  probeUnlistedStatus?: boolean
}

function fixture(input: FixtureInput = {}) {
  const persisted = new Map<string, string>()
  const invalidated: (AdminOperationImpact | undefined)[] = []
  const reads: Array<{ id: string, version: 1 | 2 }> = []
  const resolutions: string[] = []
  const pages: Array<AdminOperationLedgerCursor | null> = []
  let sessionLosses = 0
  const storage = input.storage ?? {
    getItem: (key: string) => persisted.get(key) ?? null,
    setItem: (key: string, value: string) => { persisted.set(key, value) },
    removeItem: (key: string) => { persisted.delete(key) },
  }
  const operations = createAdminOperationReconciliation({
    storage,
    fetchStatus: (id, version, signal) => {
      reads.push({ id, version })
      return input.fetchStatus?.(id, version, signal) ?? Promise.resolve(version === 2 ? pending(id) : unknown(id))
    },
    fetchDiscovery: (cursor, signal) => {
      pages.push(cursor)
      return input.fetchDiscovery?.(cursor, signal) ?? Promise.resolve({ items: [], next_cursor: null })
    },
    resolveStatus: (id, signal) => {
      resolutions.push(id)
      return input.resolveStatus?.(id, signal) ?? Promise.resolve(pending(id))
    },
    invalidate: value => { invalidated.push(value) },
    onSessionLoss: () => { sessionLosses++ },
    readFailure: error => {
      const failure = error as { code?: string, status?: number, statusCode?: number }
      return { code: failure.code ?? null, status: failure.statusCode ?? failure.status }
    },
    delay: input.delay ?? ((_ms, signal) => new Promise(resolve => {
      if (signal.aborted) resolve()
      else signal.addEventListener('abort', () => resolve(), { once: true })
    })),
    readConcurrency: input.readConcurrency,
    probeUnlistedStatus: input.probeUnlistedStatus,
  })
  operations.setAuthorityScope('admin/users')
  operations.setSessionContinuity(continuity)
  return { operations, persisted, invalidated, reads, resolutions, pages, sessionLosses: () => sessionLosses }
}

function storedRecord(id: string, marker = continuity) {
  return JSON.stringify({ operation_id: id, session_continuity: marker })
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

async function turn() {
  await new Promise(resolve => setImmediate(resolve))
}

test('a delayed pending status cannot replace an ordinary committed receipt', async () => {
  const effect = deferred<unknown>()
  const response = deferred<unknown>()
  const { operations, persisted, invalidated, reads } = fixture({ fetchStatus: () => response.promise })
  try {
    const submission = operations.submit(operationId, impact, () => effect.promise, 2)
    const refresh = operations.refreshUnresolved(true)
    await turn()
    assert.deepEqual(reads, [{ id: operationId, version: 2 }])

    effect.resolve(committed(operationId))
    assert.deepEqual(await submission, committed(operationId))
    assert.equal(operations.operations.value[0]?.phase, 'resolved')

    response.resolve(pending(operationId))
    await refresh
    assert.deepEqual(operations.operations.value[0]?.status, committed(operationId))
    assert.equal(operations.operations.value[0]?.phase, 'resolved')
    assert.equal(persisted.size, 0)
    assert.deepEqual(invalidated, [impact])
  } finally {
    operations.clearSession()
  }
})

test('a delayed durable email acceptance cannot replace a newer submitted C08 dispatch receipt', async () => {
  const effect = deferred<unknown>()
  const submitted = { operation_id: operationId, outcome: 'committed', dispatch_state: 'submitted' }
  const emailImpact = { ...impact, action: 'send_password_recovery_email' as const }
  const { operations, invalidated } = fixture({ fetchStatus: async () => submitted })
  let sends = 0
  try {
    const submission = operations.submit(operationId, emailImpact, () => {
      sends++
      return effect.promise
    }, 2)
    await turn()

    assert.deepEqual(await operations.retryStatus(operationId), submitted)
    effect.resolve({ operation_id: operationId, acceptance: 'durable', dispatch_state: 'pending' })

    const result = await submission
    assert.deepEqual(operations.operations.value[0]?.status, submitted)
    assert.equal(operations.operations.value[0]?.phase, 'resolved')
    assert.deepEqual(result, submitted)
    assert.equal(sends, 1)
    assert.deepEqual(invalidated, [emailImpact])
    assert.equal(operations.pending.value, null)
  } finally {
    operations.clearSession()
  }
})

test('an ambiguous email rejection returns an already committed C08 receipt', async () => {
  const effect = deferred<unknown>()
  const submitted = { operation_id: operationId, outcome: 'committed', dispatch_state: 'submitted' }
  const emailImpact = { ...impact, action: 'send_password_recovery_email' as const }
  const { operations } = fixture({ fetchStatus: async () => submitted })
  try {
    const submission = operations.submit(operationId, emailImpact, () => effect.promise, 2)
    await turn()

    assert.deepEqual(await operations.retryStatus(operationId), submitted)
    effect.reject({ code: 'ADMIN_OUTCOME_UNKNOWN', status: 503 })

    assert.deepEqual(await submission, submitted)
    assert.deepEqual(operations.operations.value[0]?.status, submitted)
    assert.equal(operations.operations.value[0]?.phase, 'resolved')
  } finally {
    operations.clearSession()
  }
})

test('an invalid effect response returns an already committed C08 receipt', async () => {
  const effect = deferred<unknown>()
  const committedReceipt = committed(operationId)
  const { operations } = fixture({ fetchStatus: async () => committedReceipt })
  try {
    const submission = operations.submit(operationId, impact, () => effect.promise, 2)
    await turn()

    assert.deepEqual(await operations.retryStatus(operationId), committedReceipt)
    effect.resolve({ operation_id: operationId, acceptance: 'invalid', dispatch_state: 'pending' })

    assert.deepEqual(await submission, committedReceipt)
    assert.deepEqual(operations.operations.value[0]?.status, committedReceipt)
    assert.equal(operations.operations.value[0]?.phase, 'resolved')
  } finally {
    operations.clearSession()
  }
})

test('registered operations stay independent, preserve only ID continuity locally, and invalidate each commit once', async () => {
  const { operations, persisted, invalidated } = fixture()
  const a = deferred<unknown>()
  const b = deferred<unknown>()
  const sendA = operations.submit(operationId, impact, () => a.promise, 2)
  await turn()
  const sendB = operations.submit(secondId, otherImpact, () => b.promise, 2)
  await turn()

  assert.deepEqual(operations.operations.value.map(entry => entry.phase), ['submitting', 'submitting'])
  const stored = JSON.parse(persisted.get(ADMIN_PENDING_OPERATIONS_KEY)!) as unknown[]
  assert.deepEqual(stored, [
    { operation_id: operationId, session_continuity: continuity },
    { operation_id: secondId, session_continuity: continuity },
  ])
  assert.equal(JSON.stringify(stored).includes('targetId'), false)
  assert.equal(persisted.has(ADMIN_PENDING_OPERATION_KEY), false)

  b.resolve(committed(secondId))
  await sendB
  a.resolve(committed(operationId))
  await sendA
  assert.deepEqual(invalidated, [otherImpact, impact])
  assert.equal(persisted.size, 0)
  assert.equal(operations.operations.value.filter(entry => entry.phase === 'resolved').length, 2)
  operations.clearSession()
})

test('an unresolved legacy ID keeps the conservative mutation gate until an owned terminal status is read', async () => {
  let nextStatus: unknown = unknown(operationId)
  const { operations, invalidated } = fixture({ fetchStatus: async id => id === operationId ? nextStatus : unknown(id) })
  const status = await operations.submit(operationId, impact, async () => {
    throw { code: 'ADMIN_OUTCOME_UNKNOWN', status: 503 }
  })
  assert.deepEqual(status, unknown(operationId))
  await assert.rejects(operations.submit(secondId, otherImpact, async () => committed(secondId), 2), /legacy administrative operation is unresolved/)

  nextStatus = committed(operationId)
  assert.deepEqual(await operations.retryStatus(operationId), committed(operationId))
  assert.deepEqual(invalidated, [impact])
  assert.deepEqual(await operations.submit(secondId, otherImpact, async () => committed(secondId), 2), committed(secondId))
  assert.deepEqual(invalidated, [impact, otherImpact])
  operations.clearSession()
})

test('continuity-bound legacy records restore across the new coordinator while UUID-only records are discarded', async () => {
  const first = fixture()
  first.persisted.set(ADMIN_PENDING_OPERATION_KEY, storedRecord(operationId))
  first.operations.restore()
  await first.operations.discover()
  assert.equal(first.operations.operations.value.some(entry => entry.operation_id === operationId), true)
  assert.deepEqual(JSON.parse(first.persisted.get(ADMIN_PENDING_OPERATIONS_KEY)!), [
    { operation_id: operationId, session_continuity: continuity },
  ])
  first.operations.setSessionContinuity(undefined)
  assert.deepEqual(first.operations.operations.value, [])
  first.operations.setSessionContinuity('B'.repeat(43))
  assert.equal(first.persisted.size, 0)
  assert.deepEqual(first.operations.operations.value, [])

  const legacyUuid = fixture()
  legacyUuid.persisted.set(ADMIN_PENDING_OPERATION_KEY, operationId)
  legacyUuid.operations.restore()
  assert.deepEqual(legacyUuid.operations.operations.value, [])
  assert.equal(legacyUuid.persisted.size, 0)
  first.operations.clearSession()
  legacyUuid.operations.clearSession()
})

test('storage failure does not block a registered send and server discovery recovers its outcome without replay', async () => {
  let sends = 0
  const storage = {
    getItem: () => { throw new Error('storage disabled') },
    setItem: () => { throw new Error('storage disabled') },
    removeItem: () => { throw new Error('storage disabled') },
  }
  const { operations, invalidated, reads } = fixture({
    storage,
    fetchDiscovery: async () => ({ items: [registered(operationId, 1)], next_cursor: null }),
    fetchStatus: async id => committed(id),
  })
  const result = await operations.submit(operationId, impact, async () => {
    sends++
    throw { code: 'ADMIN_OUTCOME_UNKNOWN', status: 503 }
  }, 2)
  assert.deepEqual(result, unknown(operationId))
  await operations.discover(true)
  assert.equal(sends, 1)
  assert.deepEqual(reads, [{ id: operationId, version: 2 }])
  assert.deepEqual(invalidated, [impact])
  assert.equal(operations.operations.value.find(entry => entry.operation_id === operationId)?.status.outcome, 'committed')
  operations.clearSession()
})

test('discovery paginates in order, shares a bounded read budget, and batches reload invalidation', async () => {
  const ids = [operationId, secondId, thirdId,
    '00000000-0000-4000-8000-000000000004', '00000000-0000-4000-8000-000000000005',
    '00000000-0000-4000-8000-000000000006']
  let active = 0
  let maximumActive = 0
  const statusCalls = new Map<string, number>()
  const { operations, invalidated, reads, pages } = fixture({
    readConcurrency: 2,
    fetchDiscovery: async cursor => {
      if (!cursor) return { items: ids.slice(0, 5).map((id, index) => registered(id, index + 1)), next_cursor: { registered_at: '2026-12-17T12:00:05Z', operation_id: ids[4] } }
      return { items: [registered(ids[5]!, 6)], next_cursor: null }
    },
    fetchStatus: async id => {
      active++
      maximumActive = Math.max(maximumActive, active)
      await new Promise(resolve => setTimeout(resolve, 5))
      active--
      statusCalls.set(id, (statusCalls.get(id) ?? 0) + 1)
      if (id === ids[0] || id === ids[5]) return committed(id)
      if (id === ids[1]) return pending(id)
      if (id === ids[2]) return { operation_id: id, outcome: 'not_executed' }
      return unknown(id)
    },
  })

  await operations.discover()
  assert.equal(pages.length, 2)
  assert.equal(maximumActive, 2)
  assert.equal(Math.max(...reads.map(({ id }) => statusCalls.get(id) ?? 0)), 1)
  assert.equal(operations.discovery.value.complete, true)
  assert.equal(operations.operations.value.some(entry => entry.status.outcome === 'pending'), true)
  assert.equal(operations.operations.value.some(entry => entry.status.outcome === 'not_executed'), true)
  assert.deepEqual(invalidated, [undefined])

  operations.setAuthorityScope('admin/users/other')
  await operations.discover()
  await operations.refreshUnresolved()
  assert.equal(statusCalls.get(ids[0]!), 1)
  assert.equal(statusCalls.get(ids[5]!), 1)
  assert.equal(statusCalls.get(ids[1]!), 2)
  assert.equal(invalidated.length, 1)
  operations.clearSession()
})

test('a stale authority result cannot publish after route change and an interrupted scan resumes', async () => {
  let fetchCount = 0
  const held = deferred<unknown>()
  const { operations, invalidated, pages } = fixture({
    fetchDiscovery: async () => ({ items: [registered(operationId, 1)], next_cursor: null }),
    fetchStatus: async () => {
      fetchCount++
      if (fetchCount === 1) return held.promise
      return committed(operationId)
    },
  })
  const first = operations.discover()
  await turn()
  await turn()
  assert.equal(fetchCount, 1)
  operations.setAuthorityScope('admin/users/replacement')
  held.resolve(committed(operationId))
  await first
  assert.deepEqual(invalidated, [])
  assert.equal(operations.operations.value[0]?.status.outcome, 'unknown')
  assert.equal(operations.discovery.value.complete, false)

  await operations.discover()
  assert.equal(pages.length, 2)
  assert.equal(operations.operations.value[0]?.status.outcome, 'committed')
  assert.deepEqual(invalidated, [undefined])
  operations.clearSession()
})

test('an ambiguous preparation discovered during an active scan coalesces one forced cursor restart', async () => {
  const initialPage = deferred<unknown>()
  let scans = 0
  const { operations, reads, pages } = fixture({
    fetchDiscovery: async () => {
      scans++
      if (scans === 1) return initialPage.promise
      return { items: [registered(operationId, 1)], next_cursor: null }
    },
    fetchStatus: async id => committed(id),
  })
  const initial = operations.discover()
  await turn()
  const forcedA = operations.discover(true)
  const forcedB = operations.discover(true)
  initialPage.resolve({ items: [], next_cursor: null })
  await Promise.all([initial, forcedA, forcedB])
  assert.equal(scans, 2)
  assert.equal(pages.length, 2)
  assert.deepEqual(reads, [{ id: operationId, version: 2 }])
  assert.equal(operations.operations.value[0]?.status.outcome, 'committed')
  operations.clearSession()
})

test('ambiguous resolution falls back to an owned GET and only proven non-execution clears uncertainty', async () => {
  let readNumber = 0
  const { operations, invalidated, reads, resolutions } = fixture({
    fetchDiscovery: async () => ({ items: [registered(operationId, 1)], next_cursor: null }),
    fetchStatus: async id => {
      readNumber++
      return readNumber === 1 ? pending(id) : { operation_id: id, outcome: 'not_executed' }
    },
    resolveStatus: async () => { throw { code: 'ADMIN_OUTCOME_UNKNOWN', status: 503 } },
  })
  await operations.discover()
  assert.deepEqual(operations.operations.value[0]?.status, pending(operationId))
  assert.deepEqual(await operations.resolve(operationId), { operation_id: operationId, outcome: 'not_executed' })
  assert.deepEqual(resolutions, [operationId])
  assert.equal(reads.length, 2)
  assert.deepEqual(invalidated, [])
  assert.equal(operations.operations.value[0]?.phase, 'resolved')
  operations.clearSession()
})

test('read-only receipts for an exact-session ID do not create coordinator entries or invalidate state', async () => {
  const { operations, reads, invalidated } = fixture({
    fetchStatus: async id => committed(id),
    fetchDiscovery: async () => ({ items: [registered(operationId, 1)], next_cursor: null }),
  })
  assert.deepEqual(await operations.readStatus(operationId), committed(operationId))
  assert.deepEqual(reads, [{ id: operationId, version: 1 }])
  assert.deepEqual([...operations.operations.value], [])
  assert.deepEqual(invalidated, [])
  await operations.discover()
  assert.deepEqual(reads, [{ id: operationId, version: 1 }, { id: operationId, version: 2 }])
  assert.equal(operations.operations.value[0]?.status.outcome, 'committed')
  assert.deepEqual(invalidated, [undefined])
  operations.clearSession()
})

test('bounded discovery still resolves an older stored ID and keeps true legacy uncertainty', async () => {
  const { operations, persisted, reads, invalidated } = fixture({
    probeUnlistedStatus: true,
    fetchStatus: async (id, version) => id === operationId && version === 2
      ? { operation_id: id, outcome: 'not_executed' }
      : unknown(id),
  })
  persisted.set(ADMIN_PENDING_OPERATIONS_KEY, JSON.stringify([
    JSON.parse(storedRecord(operationId)), JSON.parse(storedRecord(secondId)),
  ]))
  await operations.discover()
  assert.deepEqual(reads, [
    { id: operationId, version: 2 }, { id: secondId, version: 2 },
  ])
  assert.equal(operations.operations.value.find(entry => entry.operation_id === operationId)?.phase, 'resolved')
  assert.equal(operations.operations.value.find(entry => entry.operation_id === secondId)?.phase, 'unresolved')
  assert.deepEqual(invalidated, [])
  operations.clearSession()
})

test('prepared summaries avoid status fan-out and terminal changes still require a receipt', async () => {
  let terminal = false
  const { operations, reads, invalidated } = fixture({
    fetchDiscovery: async () => ({
      items: [
        { ...registered(operationId, 1), status: terminal ? 'registered' : 'prepared' },
        { ...registered(secondId, 2), status: 'prepared' },
      ],
      next_cursor: null,
    }),
    fetchStatus: async id => committed(id),
  })
  await operations.discover()
  await operations.refreshUnresolved(true)
  assert.deepEqual(reads, [])
  assert.deepEqual(operations.operations.value.map(entry => entry.status.outcome), ['pending', 'pending'])
  terminal = true
  await operations.discover(true)
  await operations.refreshUnresolved(true)
  assert.deepEqual(reads, [{ id: operationId, version: 2 }])
  assert.deepEqual(invalidated, [undefined])
  operations.clearSession()
})

test('lost legacy submission recovery coalesces into one bounded ID-bound read sequence without replay', async () => {
  const firstTab = fixture()
  let sends = 0
  assert.deepEqual(await firstTab.operations.submit(operationId, impact, async () => {
    sends++
    assert.deepEqual(JSON.parse(firstTab.persisted.get(ADMIN_PENDING_OPERATION_KEY)!), {
      operation_id: operationId, session_continuity: continuity,
    })
    throw new Error('response lost')
  }), unknown(operationId))
  await assert.rejects(firstTab.operations.submit(operationId, impact, async () => {
    sends++
    return committed(operationId)
  }), /unresolved/)
  assert.equal(sends, 1)

  let reads = 0
  const storage = {
    getItem: (key: string) => firstTab.persisted.get(key) ?? null,
    setItem: (key: string, value: string) => { firstTab.persisted.set(key, value) },
    removeItem: (key: string) => { firstTab.persisted.delete(key) },
  }
  const reloaded = fixture({
    storage,
    fetchStatus: async id => ++reads === 1 ? unknown(id) : committed(id),
    delay: async () => {},
  })
  const reconciliation = reloaded.operations.reconcile(operationId)
  assert.strictEqual(reloaded.operations.reconcile(operationId), reconciliation)
  assert.deepEqual(await reconciliation, committed(operationId))
  assert.equal(reads, 2)
  assert.deepEqual(reloaded.invalidated, [undefined])
  assert.equal(firstTab.persisted.size, 0)
  assert.deepEqual(reloaded.operations.pending.value, null)
  firstTab.operations.clearSession()
  reloaded.operations.clearSession()
})

test('bounded unknown and typed assurance denial retain the legacy ID, while confirmed session loss clears it', async () => {
  let denial: { code: string, status: number } | undefined
  const { operations, persisted, reads, invalidated, sessionLosses } = fixture({
    fetchStatus: async id => {
      if (denial) throw denial
      return unknown(id)
    },
    delay: async () => {},
  })
  persisted.set(ADMIN_PENDING_OPERATION_KEY, storedRecord(operationId))
  assert.deepEqual(await operations.reconcile(), unknown(operationId))
  assert.equal(reads.length, 3)
  denial = { code: 'ADMIN_ASSURANCE_REQUIRED', status: 403 }
  assert.deepEqual((await operations.reconcile())?.outcome, 'unavailable')
  assert.equal(reads.length, 4)
  assert.equal(sessionLosses(), 0)
  assert.equal(persisted.get(ADMIN_PENDING_OPERATION_KEY), storedRecord(operationId))
  assert.deepEqual(invalidated, [])
  denial = { code: 'SESSION_REVOKED', status: 401 }
  assert.equal(await operations.reconcile(), null)
  assert.equal(sessionLosses(), 1)
  assert.equal(persisted.size, 0)
  assert.equal(operations.lastStatus.value, null)
  operations.clearSession()
})

test('legacy confirmation-stage unavailability clears local pending while ambiguous failures retain the ID', async () => {
  for (const status of [502, 503]) {
    const { operations, persisted, reads, invalidated } = fixture()
    const failure = { code: 'ADMIN_CONFIRMATION_UNAVAILABLE', status }
    let sends = 0
    await assert.rejects(operations.submit(operationId, impact, async () => {
      sends++
      throw failure
    }), error => error === failure)
    assert.equal(sends, 1)
    assert.equal(persisted.size, 0)
    assert.equal(operations.pending.value, null)
    assert.deepEqual(reads, [])
    assert.deepEqual(invalidated, [])
    operations.clearSession()
  }

  for (const failure of [
    { code: 'ADMIN_OUTCOME_UNKNOWN', status: 503 },
    { code: 'ADMIN_SERVICE_UNAVAILABLE', status: 503 },
    { code: 'ADMIN_OPERATION_UNAVAILABLE', status: 500 },
    { code: 'ADMIN_OPERATION_CONFLICT', status: 409 },
    { code: 'ADMIN_PROOF_CONSUMED', status: 409 },
    { code: 'ADMIN_CONFIRMATION_UNAVAILABLE', status: 500 },
  ]) {
    const { operations, persisted, reads } = fixture({ fetchStatus: async id => unknown(id), delay: async () => {} })
    let sends = 0
    assert.deepEqual(await operations.submit(operationId, impact, async () => {
      sends++
      throw failure
    }), unknown(operationId))
    await assert.rejects(operations.submit(operationId, impact, async () => { sends++ }), /unresolved/)
    assert.deepEqual(await operations.reconcile(), unknown(operationId))
    assert.equal(sends, 1)
    assert.deepEqual(reads, [{ id: operationId, version: 1 }, { id: operationId, version: 1 }, { id: operationId, version: 1 }])
    assert.equal(persisted.get(ADMIN_PENDING_OPERATION_KEY), storedRecord(operationId))
    operations.clearSession()
  }
})

test('legacy execution-stage unavailability releases its local lock before a distinct manual submission', async () => {
  const { operations, persisted, reads, invalidated } = fixture()
  const failure = { code: 'ADMIN_OPERATION_UNAVAILABLE', status: 503 }
  let sends = 0
  await assert.rejects(operations.submit(operationId, impact, async () => {
    sends++
    throw failure
  }), error => error === failure)
  assert.equal(sends, 1)
  assert.equal(persisted.size, 0)
  assert.deepEqual(reads, [])
  assert.deepEqual(invalidated, [])
  assert.deepEqual(await operations.submit(secondId, impact, async () => {
    sends++
    return committed(secondId)
  }), committed(secondId))
  assert.equal(sends, 2)
  assert.deepEqual(invalidated, [impact])
  operations.clearSession()
})

test('acknowledged durable mail receipt invalidates only its impact and later dispatch reads remain read-only', async () => {
  const submitted = { operation_id: operationId, outcome: 'committed', dispatch_state: 'submitted' }
  const { operations, invalidated, reads, persisted } = fixture({ fetchStatus: async () => submitted })
  const emailImpact = { ...impact, action: 'send_password_recovery_email' as const }
  const response = { operation_id: operationId, acceptance: 'durable', dispatch_state: 'pending' }
  assert.deepEqual(await operations.submit(operationId, emailImpact, async () => response), {
    operation_id: operationId, outcome: 'committed', dispatch_state: 'pending',
  })
  assert.deepEqual(invalidated, [emailImpact])
  assert.equal(persisted.size, 0)
  assert.deepEqual(await operations.readStatus(operationId), submitted)
  assert.deepEqual(reads, [{ id: operationId, version: 1 }])
  assert.deepEqual(invalidated, [emailImpact])
  operations.clearSession()
})

test('a failed email receipt check preserves durable acceptance and can be retried with C08', async () => {
  const submitted = { operation_id: operationId, outcome: 'committed', dispatch_state: 'submitted' }
  let statusReads = 0
  const { operations, invalidated, reads, resolutions, persisted } = fixture({
    fetchStatus: async () => {
      statusReads++
      if (statusReads === 1) throw new Error('Receipt check failed')
      if (statusReads === 2) return unknown(operationId)
      return submitted
    },
  })
  const emailImpact = { ...impact, action: 'resend_email_verification' as const }
  const accepted = { operation_id: operationId, outcome: 'committed', dispatch_state: 'pending' }
  const response = { operation_id: operationId, acceptance: 'durable', dispatch_state: 'pending' }
  let sends = 0
  assert.deepEqual(await operations.submit(operationId, emailImpact, async () => {
    sends++
    return response
  }, 2), accepted)

  for (let attempt = 0; attempt < 2; attempt++) {
    assert.deepEqual(await operations.retryStatus(operationId), { operation_id: operationId, outcome: 'unavailable' })
    assert.deepEqual(operations.operations.value[0]?.status, accepted)
    assert.equal(operations.operations.value[0]?.checking, false)
    assert.equal(operations.pending.value, null)
  }
  assert.deepEqual(await operations.retryStatus(operationId), submitted)
  assert.deepEqual(operations.operations.value[0]?.status, submitted)
  assert.deepEqual(reads, Array.from({ length: 3 }, () => ({ id: operationId, version: 2 })))
  assert.deepEqual(invalidated, [emailImpact])
  assert.equal(resolutions.length, 0)
  assert.equal(persisted.size, 0)
  assert.equal(sends, 1)
  operations.clearSession()
})

test('a late status from a replaced exact session cannot publish or invalidate', async () => {
  const held = deferred<unknown>()
  const { operations, persisted, invalidated } = fixture({ fetchStatus: async () => held.promise })
  persisted.set(ADMIN_PENDING_OPERATION_KEY, storedRecord(operationId))
  const reading = operations.readStatus(operationId)
  await turn()
  operations.clearSession()
  held.resolve(committed(operationId))
  assert.equal(await reading, null)
  assert.deepEqual(invalidated, [])
  assert.equal(operations.lastStatus.value, null)
})

test('continuity gates local restoration and new continuity cannot inherit another session lock', async () => {
  const { operations, persisted, reads } = fixture({ fetchStatus: async id => committed(id) })
  operations.setSessionContinuity(undefined)
  persisted.set(ADMIN_PENDING_OPERATION_KEY, operationId)
  operations.restore()
  assert.equal(operations.pending.value, null)
  assert.equal(await operations.reconcile(), null)
  assert.deepEqual(reads, [])
  assert.equal(persisted.get(ADMIN_PENDING_OPERATION_KEY), operationId)

  operations.setSessionContinuity(continuity)
  assert.equal(operations.pending.value, null)
  assert.equal(persisted.size, 0)
  persisted.set(ADMIN_PENDING_OPERATION_KEY, storedRecord(operationId))
  operations.setSessionContinuity(undefined)
  assert.deepEqual(operations.pending.value, null)
  assert.equal(await operations.reconcile(), null)
  operations.setSessionContinuity('B'.repeat(43))
  assert.equal(operations.pending.value, null)
  assert.equal(persisted.size, 0)
  assert.deepEqual(reads, [])
  operations.clearSession()
})

test('missing continuity suppresses late reads and submissions, while clear blocks later sends', async () => {
  const heldRead = deferred<unknown>()
  const readingFixture = fixture({ fetchStatus: async () => heldRead.promise })
  readingFixture.persisted.set(ADMIN_PENDING_OPERATION_KEY, storedRecord(operationId))
  const reading = readingFixture.operations.reconcile()
  await turn()
  readingFixture.operations.setSessionContinuity(undefined)
  heldRead.resolve(committed(operationId))
  assert.equal(await reading, null)
  assert.equal(readingFixture.persisted.get(ADMIN_PENDING_OPERATION_KEY), storedRecord(operationId))
  assert.equal(readingFixture.operations.pending.value, null)
  assert.deepEqual(readingFixture.invalidated, [])

  readingFixture.operations.clearSession()
  let sends = 0
  await assert.rejects(readingFixture.operations.submit(operationId, impact, async () => { sends++ }), /continuity is unavailable/)
  assert.equal(sends, 0)
  readingFixture.operations.clearSession()
})

test('separate tabs retain independent legacy locks for the same server session', async () => {
  const firstTab = fixture({ fetchStatus: async id => committed(id), delay: async () => {} })
  const secondTab = fixture({ fetchStatus: async id => unknown(id), delay: async () => {} })
  firstTab.persisted.set(ADMIN_PENDING_OPERATION_KEY, storedRecord(operationId))
  secondTab.persisted.set(ADMIN_PENDING_OPERATION_KEY, storedRecord(secondId))
  firstTab.operations.restore()
  secondTab.operations.restore()

  assert.deepEqual(await firstTab.operations.reconcile(), committed(operationId))
  assert.equal(firstTab.persisted.size, 0)
  assert.equal(secondTab.persisted.get(ADMIN_PENDING_OPERATION_KEY), storedRecord(secondId))
  assert.deepEqual(await secondTab.operations.reconcile(), unknown(secondId))
  assert.equal(secondTab.persisted.get(ADMIN_PENDING_OPERATION_KEY), storedRecord(secondId))
  assert.deepEqual(firstTab.invalidated, [undefined])
  assert.deepEqual(secondTab.invalidated, [])
  firstTab.operations.clearSession()
  secondTab.operations.clearSession()
})

test('an in-flight operation ID rejects a duplicate callback while unrelated registered work can proceed', async () => {
  const held = deferred<unknown>()
  const { operations } = fixture()
  const first = operations.submit(operationId, impact, () => held.promise, 2)
  await turn()
  assert.equal(operations.pending.value?.phase, 'submitting')
  await assert.rejects(operations.submit(operationId, impact, async () => committed(operationId), 2), /already being submitted/)
  assert.deepEqual(await operations.submit(secondId, otherImpact, async () => committed(secondId), 2), committed(secondId))
  held.resolve(committed(operationId))
  assert.deepEqual(await first, committed(operationId))
  operations.clearSession()
})
