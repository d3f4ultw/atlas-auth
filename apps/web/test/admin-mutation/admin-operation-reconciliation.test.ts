import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ADMIN_PENDING_OPERATION_KEY, createAdminOperationReconciliation, type AdminOperationImpact } from '../../utils/admin-operation-reconciliation'

const operationId = '00000000-0000-4000-8000-000000000001'
const impact: AdminOperationImpact = { action: 'change_role', targetId: '00000000-0000-4000-8000-000000000002' }
const committed = { operation_id: operationId, outcome: 'committed' }
const unknown = { operation_id: operationId, outcome: 'unknown' }

function fixture(read: () => Promise<unknown>) {
  const persisted = new Map<string, string>()
  const invalidated: (AdminOperationImpact | undefined)[] = []
  const reads: string[] = []
  let sessionLosses = 0
  const options = {
    storage: {
      getItem: (key: string) => persisted.get(key) ?? null,
      setItem: (key: string, value: string) => { persisted.set(key, value) },
      removeItem: (key: string) => { persisted.delete(key) },
    },
    fetchStatus: (id: string) => { reads.push(id); return read() },
    invalidate: (value?: AdminOperationImpact) => { invalidated.push(value) },
    onSessionLoss: () => { sessionLosses++ },
    readFailure: (error: unknown) => {
      const failure = error as { code?: string, status?: number }
      return { code: failure.code ?? null, status: failure.status }
    },
    delay: async () => {},
  }
  return { operations: createAdminOperationReconciliation(options), options, persisted, invalidated, reads, sessionLosses: () => sessionLosses }
}

test('lost submission persists only the original ID, and recovery coalesces into one bounded read sequence', async () => {
  let remaining = 1
  const { operations, options, persisted, invalidated, reads } = fixture(async () => remaining-- ? unknown : committed)
  let sends = 0
  assert.deepEqual(await operations.submit(operationId, impact, async () => {
    sends++
    assert.deepEqual([...persisted], [[ADMIN_PENDING_OPERATION_KEY, operationId]])
    throw new Error('response lost')
  }), unknown)
  await assert.rejects(operations.submit(operationId, impact, async () => { sends++ }), /unresolved/)
  assert.equal(sends, 1)
  assert.deepEqual(invalidated, [])

  const reloaded = createAdminOperationReconciliation(options)
  const first = reloaded.reconcile()
  assert.equal(reloaded.reconcile(), first)
  assert.deepEqual(await first, committed)
  assert.deepEqual(reads, [operationId, operationId])
  assert.deepEqual(invalidated, [undefined])
  assert.equal(persisted.size, 0)
  assert.equal(reloaded.pending.value, null)
})

test('bounded unknown and assurance denial retain the pending ID; confirmed session loss clears it', async () => {
  let denial: { code: string, status: number } | undefined
  const { operations, persisted, reads, invalidated, sessionLosses } = fixture(async () => {
    if (denial) throw denial
    return unknown
  })
  persisted.set(ADMIN_PENDING_OPERATION_KEY, operationId)
  assert.deepEqual(await operations.reconcile(), unknown)
  assert.equal(reads.length, 3)
  denial = { code: 'ADMIN_ASSURANCE_REQUIRED', status: 403 }
  assert.deepEqual(await operations.reconcile(), unknown)
  assert.equal(reads.length, 4)
  assert.equal(sessionLosses(), 0)
  assert.equal(persisted.get(ADMIN_PENDING_OPERATION_KEY), operationId)
  assert.deepEqual(invalidated, [])
  denial = { code: 'SESSION_REVOKED', status: 401 }
  assert.equal(await operations.reconcile(), null)
  assert.equal(sessionLosses(), 1)
  assert.equal(persisted.size, 0)
  assert.equal(operations.lastStatus.value, null)
})

test('confirmed confirmation-stage unavailability clears the pending ID while uncertain failures retain it', async () => {
  for (const status of [503, 502]) {
    const { operations, persisted, reads, invalidated } = fixture(async () => unknown)
    const failure = { code: 'ADMIN_CONFIRMATION_UNAVAILABLE', status }
    let submissions = 0
    await assert.rejects(
      operations.submit(operationId, impact, async () => {
        submissions++
        throw failure
      }),
      error => error === failure,
    )
    assert.equal(submissions, 1)
    assert.equal(persisted.size, 0)
    assert.equal(operations.pending.value, null)
    assert.deepEqual(reads, [])
    assert.deepEqual(invalidated, [])
  }

  for (const uncertain of [
    { code: 'ADMIN_OUTCOME_UNKNOWN', status: 503 },
    { code: 'ADMIN_SERVICE_UNAVAILABLE', status: 503 },
    { code: 'ADMIN_OPERATION_CONFLICT', status: 409 },
    { code: 'ADMIN_PROOF_CONSUMED', status: 409 },
    { code: 'ADMIN_CONFIRMATION_UNAVAILABLE', status: 500 },
  ]) {
    const { operations, persisted, reads } = fixture(async () => unknown)
    let submissions = 0
    assert.deepEqual(await operations.submit(operationId, impact, async () => {
      submissions++
      throw uncertain
    }), unknown)
    await assert.rejects(operations.submit(operationId, impact, async () => { submissions++ }), /unresolved/)
    assert.deepEqual(await operations.reconcile(), unknown)
    assert.equal(submissions, 1)
    assert.deepEqual(reads, [operationId, operationId, operationId])
    assert.equal(persisted.get(ADMIN_PENDING_OPERATION_KEY), operationId)
  }
})

test('acknowledged receipt invalidates only its impact and authenticated mail dispatch is independent', async () => {
  const submitted = { ...committed, dispatch_state: 'submitted' }
  const { operations, invalidated, persisted } = fixture(async () => submitted)
  const emailImpact = { ...impact, action: 'send_password_recovery_email' } as const
  const receipt = { operation_id: operationId, acceptance: 'durable', dispatch_state: 'pending' }
  assert.deepEqual(await operations.submit(operationId, emailImpact, async () => receipt), { ...committed, dispatch_state: 'pending' })
  assert.deepEqual(invalidated, [emailImpact])
  assert.equal(persisted.size, 0)
  assert.deepEqual(await operations.readStatus(operationId), submitted)
  assert.deepEqual(invalidated, [emailImpact])
})

test('a late result from the previous session cannot publish or invalidate', async () => {
  let release!: (value: unknown) => void
  const unresolved = new Promise(resolve => { release = resolve })
  const { operations, persisted, invalidated } = fixture(async () => unresolved)
  persisted.set(ADMIN_PENDING_OPERATION_KEY, operationId)
  const first = operations.reconcile()
  operations.clearSession()
  release(committed)
  assert.equal(await first, null)
  assert.deepEqual(invalidated, [])
  assert.equal(operations.lastStatus.value, null)
})

test('two same-actor tabs keep independent pending IDs and reconcile independently', async () => {
  const otherOperationId = '00000000-0000-4000-8000-000000000003'
  const firstTab = fixture(async () => ({ operation_id: operationId, outcome: 'committed' }))
  const secondTab = fixture(async () => ({ operation_id: otherOperationId, outcome: 'unknown' }))

  firstTab.persisted.set(ADMIN_PENDING_OPERATION_KEY, operationId)
  secondTab.persisted.set(ADMIN_PENDING_OPERATION_KEY, otherOperationId)
  const firstController = createAdminOperationReconciliation(firstTab.options)
  const secondController = createAdminOperationReconciliation(secondTab.options)

  assert.deepEqual(await firstController.reconcile(), { operation_id: operationId, outcome: 'committed' })
  assert.equal(firstTab.persisted.size, 0)
  assert.equal(secondTab.persisted.get(ADMIN_PENDING_OPERATION_KEY), otherOperationId)
  assert.deepEqual(firstTab.reads, [operationId])

  assert.deepEqual(await secondController.reconcile(), { operation_id: otherOperationId, outcome: 'unknown' })
  assert.equal(secondTab.persisted.get(ADMIN_PENDING_OPERATION_KEY), otherOperationId)
  assert.deepEqual(secondTab.reads, [otherOperationId, otherOperationId, otherOperationId])
})

test('an in-flight submission blocks a second callback in the same tab', async () => {
  let release!: (value: unknown) => void
  const response = new Promise<unknown>(resolve => { release = resolve })
  const { operations, persisted } = fixture(async () => unknown)
  let firstSends = 0
  let secondSends = 0

  const first = operations.submit(operationId, impact, async () => {
    firstSends++
    return response
  })
  await Promise.resolve()
  assert.equal(operations.pending.value?.phase, 'submitting')
  assert.equal(persisted.get(ADMIN_PENDING_OPERATION_KEY), operationId)

  await assert.rejects(
    operations.submit('00000000-0000-4000-8000-000000000004', impact, async () => {
      secondSends++
      return committed
    }),
    /unresolved/,
  )
  assert.equal(firstSends, 1)
  assert.equal(secondSends, 0)
  assert.equal(persisted.get(ADMIN_PENDING_OPERATION_KEY), operationId)

  release(committed)
  assert.deepEqual(await first, committed)
  assert.equal(persisted.size, 0)
})
