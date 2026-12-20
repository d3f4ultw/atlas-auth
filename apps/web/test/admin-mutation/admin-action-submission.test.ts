import assert from 'node:assert/strict'
import test from 'node:test'
import type { AdminMutationIntent } from '../../server/utils/admin-mutation-contract'
import { adminActionErrorMessage, submitAdminAction, snapshotAdminMutationIntent } from '../../utils/admin-action-submission'

const targetId = '00000000-0000-4000-8000-000000000002'
const operationId = '00000000-0000-4000-8000-000000000003'
const reference = { operation_id: operationId, expires_at: '2026-12-17T12:05:00Z', tag: 'a'.repeat(64) }
const expectedTarget = { assigned_role: 'user' as const, status: 'active' as const, email_verified: true, email: 'target@example.test' }
const cases: Array<{ intent: AdminMutationIntent; path: string; method: 'POST' | 'PATCH'; extra?: object }> = [
  { intent: { action: 'change_role', target_user_id: targetId, expected_target: expectedTarget, parameters: { previous_role: 'user', new_role: 'support' } }, path: `users/${targetId}/role`, method: 'PATCH', extra: { previous_role: 'user', new_role: 'support' } },
  { intent: { action: 'suspend_account', target_user_id: targetId, expected_target: expectedTarget, parameters: {} }, path: `users/${targetId}/suspend`, method: 'POST' },
  { intent: { action: 'disable_account', target_user_id: targetId, expected_target: expectedTarget, parameters: {} }, path: `users/${targetId}/disable`, method: 'POST' },
  { intent: { action: 'reactivate_account', target_user_id: targetId, expected_target: { ...expectedTarget, status: 'disabled' }, parameters: {} }, path: `users/${targetId}/reactivate`, method: 'POST' },
  { intent: { action: 'revoke_session', target_user_id: targetId, expected_target: expectedTarget, parameters: { management_id: '00000000-0000-4000-8000-000000000004' } }, path: `users/${targetId}/sessions/00000000-0000-4000-8000-000000000004/revoke`, method: 'POST' },
  { intent: { action: 'send_password_recovery_email', target_user_id: targetId, expected_target: expectedTarget, parameters: {} }, path: `users/${targetId}/password-recovery`, method: 'POST' },
  { intent: { action: 'resend_email_verification', target_user_id: targetId, expected_target: expectedTarget, parameters: {} }, path: `users/${targetId}/email-verification`, method: 'POST' },
]

function credentials() {
  return { password: 'synthetic-password', totp_code: '123456' }
}

function coordinator(calls: Array<{ operationId: string; impact: object; send: () => Promise<unknown> }>) {
  return {
    async submit(operationId: string, impact: object, send: () => Promise<unknown>) {
      calls.push({ operationId, impact, send })
      return send() as never
    },
  }
}

test('snapshots intent into a validated detached value', () => {
  const source: AdminMutationIntent = structuredClone(cases[0]!.intent)
  const snapshot = snapshotAdminMutationIntent(source)
  assert.deepEqual(snapshot, source)
  assert.notStrictEqual(snapshot, source)
  assert.notStrictEqual(snapshot.expected_target, source.expected_target)
  if (snapshot.action === 'change_role' && source.action === 'change_role') {
    source.parameters.new_role = 'admin'
    source.expected_target.email = 'changed@example.test'
    assert.equal(snapshot.parameters.new_role, 'support')
    assert.equal(snapshot.expected_target.email, 'target@example.test')
  }
  const invalid = structuredClone(cases[0]!.intent)
  invalid.target_user_id = 'invalid'
  assert.throws(() => snapshotAdminMutationIntent(invalid), TypeError)
})

test('maps known server failures to a bounded set of user-facing categories', () => {
  const mappings: Array<[string, string]> = [
    ['ADMIN_CONFIRMATION_FAILED', 'factors'],
    ['ADMIN_ASSURANCE_REQUIRED', 'assurance'],
    ['ADMIN_STATE_CONFLICT', 'stale'],
    ['ADMIN_TARGET_NOT_FOUND', 'stale'],
    ['ADMIN_TARGET_INELIGIBLE', 'ineligible'],
    ['ADMIN_RATE_LIMITED', 'throttled'],
    ['ADMIN_PROOF_INVALID', 'expired'],
    ['ADMIN_PROOF_CONSUMED', 'expired'],
    ['ADMIN_PROOF_EXPIRED', 'expired'],
    ['SESSION_REVOKED', 'denied'],
  ]
  for (const [code, category] of mappings) {
    assert.equal(adminActionErrorMessage({ statusMessage: code, message: 'private upstream detail' }), category)
  }
  assert.equal(adminActionErrorMessage({ statusMessage: 'unrecognized-internal-code' }), 'unavailable')
  assert.equal(adminActionErrorMessage(new Error('transport detail')), 'unavailable')
})

test('maps every action to its fixed BFF route and binds exact reference, expected target and credentials', async () => {
  for (const item of cases) {
    const calls: Array<{ path: string; options: Record<string, unknown> }> = []
    const coordinated: Array<{ operationId: string; impact: object; send: () => Promise<unknown> }> = []
    const controller = new AbortController()
    const result = await submitAdminAction(item.intent, credentials(), controller.signal, () => {}, async (path, options) => {
      calls.push({ path, options: { ...options, body: structuredClone(options.body) } })
      if (path.endsWith('/operation-references')) return reference
      return { operation_id: operationId, outcome: 'committed' }
    }, coordinator(coordinated))
    assert.deepEqual(result, { operation_id: operationId, outcome: 'committed' })
    assert.equal(calls.length, 2)
    assert.deepEqual(calls.map(call => call.path), [
      '/api/bff/admin/operation-references', `/api/bff/admin/${item.path}`,
    ])
    assert.deepEqual(calls.map(call => call.options.method), ['POST', item.method])
    for (const call of calls) {
      assert.equal(call.options.retry, 0)
      assert.equal(call.options.cache, 'no-store')
    }
    assert.strictEqual(calls[0]!.options.signal, controller.signal)
    assert.equal(calls[1]!.options.signal, undefined)
    assert.deepEqual(calls[0]!.options.body, item.intent)
    assert.deepEqual(calls[1]!.options.body, {
      operation_reference: reference,
      expected_target: item.intent.expected_target,
      confirmation: { password: 'synthetic-password', totp_code: '123456' },
      ...item.extra,
    })
    assert.deepEqual(coordinated.map(({ operationId: id, impact }) => ({ id, impact })), [{
      id: operationId, impact: { action: item.intent.action, targetId },
    }])
  }
})

test('abort before preparation sends no request and abort during preparation prevents effect dispatch', async () => {
  const alreadyAborted = new AbortController()
  alreadyAborted.abort()
  let sends = 0
  await assert.rejects(submitAdminAction(cases[1]!.intent, credentials(), alreadyAborted.signal, () => {}, async () => {
    sends++
    return reference
  }, coordinator([])), { name: 'AbortError' })
  assert.equal(sends, 0)

  const controller = new AbortController()
  let releasePrepare!: (value: unknown) => void
  const pendingPrepare = new Promise<unknown>((resolve) => { releasePrepare = resolve })
  const work = submitAdminAction(cases[1]!.intent, credentials(), controller.signal, () => {}, async () => {
    sends++
    return pendingPrepare
  }, coordinator([]))
  controller.abort()
  releasePrepare(reference)
  await assert.rejects(work, { name: 'AbortError' })
  assert.equal(sends, 1)
})

test('malformed preparation response fails closed without coordinating or sending an effect', async () => {
  let calls = 0
  const work = submitAdminAction(cases[1]!.intent, credentials(), new AbortController().signal, () => {}, async () => {
    calls++
    return { ...reference, operation_id: 'bad-id' }
  }, coordinator([]))
  await assert.rejects(work, /Invalid administrative operation reference/)
  assert.equal(calls, 1)
})

test('dispatch callback fires once and the dispatched request is neither aborted nor replayed', async () => {
  const controller = new AbortController()
  const coordinated: Array<{ operationId: string; impact: object; send: () => Promise<unknown> }> = []
  let effects = 0
  let dispatches = 0
  let effectOptions: { signal?: AbortSignal } | undefined
  const work = submitAdminAction(cases[1]!.intent, credentials(), controller.signal, () => {
    dispatches++
    controller.abort()
  }, async (path, options) => {
    if (path.endsWith('/operation-references')) return reference
    effects++
    effectOptions = options
    return { operation_id: operationId, outcome: 'committed' }
  }, coordinator(coordinated))
  assert.deepEqual(await work, { operation_id: operationId, outcome: 'committed' })
  assert.equal(dispatches, 1)
  assert.equal(effects, 1)
  assert.equal(effectOptions?.signal, undefined)
  assert.equal(coordinated.length, 1)
  assert.equal(coordinated[0]?.operationId, operationId)
})
