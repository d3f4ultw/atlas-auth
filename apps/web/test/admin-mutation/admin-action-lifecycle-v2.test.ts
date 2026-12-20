import assert from 'node:assert/strict'
import test from 'node:test'
import type { AdminMutationIntent } from '../../server/utils/admin-mutation-contract'
import { parseAdminOperationStatus } from '../../shared/utils/admin-operation-status'
import { submitAdminAction } from '../../utils/admin-action-submission'

const targetId = '00000000-0000-4000-8000-000000000002'
const operationId = '00000000-0000-4000-8000-000000000003'
const reference = {
  version: 2,
  operation_id: operationId,
  expires_at: '2026-12-17T12:05:00Z',
  tag: 'a'.repeat(64),
}
const intent: AdminMutationIntent = {
  action: 'suspend_account',
  target_user_id: targetId,
  expected_target: { assigned_role: 'user', status: 'active', email_verified: true, email: 'target@example.test' },
  parameters: {},
}
const credentials = () => ({ password: 'synthetic-password', totp_code: '123456' })

test('v2 submit pins an exact registered reference and sends only BFF lifecycle markers', async () => {
  const calls: Array<{ path: string, options: Record<string, unknown> }> = []
  const coordinated: Array<{ operationId: string, version?: 1 | 2 }> = []
  let dispatches = 0
  const result = await submitAdminAction(intent, credentials(), new AbortController().signal, () => { dispatches++ },
    async (path, options) => {
      calls.push({ path, options: { ...options, body: structuredClone(options.body) } })
      if (path.endsWith('/operation-references?version=2')) return reference
      return { operation_id: operationId, outcome: 'committed' }
    },
    {
      async submit(id, _impact, send, version) {
        coordinated.push({ operationId: id, version })
        return send() as never
      },
    },
    { lifecycleVersion: 2 },
  )

  assert.deepEqual(result, { operation_id: operationId, outcome: 'committed' })
  assert.equal(dispatches, 1)
  assert.deepEqual(calls.map(call => call.path), [
    '/api/bff/admin/operation-references?version=2',
    `/api/bff/admin/users/${targetId}/suspend?version=2`,
  ])
  assert.deepEqual(calls[1]?.options.body, {
    operation_reference: reference,
    expected_target: intent.expected_target,
    confirmation: { password: 'synthetic-password', totp_code: '123456' },
  })
  assert.deepEqual(coordinated, [{ operationId, version: 2 }])
})

test('ambiguous v2 preparation triggers server discovery without dispatching an effect', async () => {
  const paths: string[] = []
  const discovery: boolean[] = []
  let effects = 0
  await assert.rejects(submitAdminAction(intent, credentials(), new AbortController().signal, () => {}, async path => {
    paths.push(path)
    throw { statusCode: 503 }
  }, {
    async submit(id, _impact, send) {
      effects++
      return parseAdminOperationStatus(await send(), id) ?? { operation_id: id, outcome: 'unknown' }
    },
    async discover(force) { discovery.push(Boolean(force)) },
  }, { lifecycleVersion: 2 }))
  assert.deepEqual(paths, ['/api/bff/admin/operation-references?version=2'])
  assert.deepEqual(discovery, [true])
  assert.equal(effects, 0)
})

test('cancellation after a possibly completed v2 preparation discovers registration and never dispatches', async () => {
  const controller = new AbortController()
  const discovery: boolean[] = []
  const paths: string[] = []
  let release!: (value: unknown) => void
  const prepared = new Promise<unknown>(resolve => { release = resolve })
  let effects = 0
  const work = submitAdminAction(intent, credentials(), controller.signal, () => {}, async path => {
    paths.push(path)
    return prepared
  }, {
    async submit(id, _impact, send) {
      effects++
      return parseAdminOperationStatus(await send(), id) ?? { operation_id: id, outcome: 'unknown' }
    },
    async discover(force) { discovery.push(Boolean(force)) },
  }, { lifecycleVersion: 2 })
  controller.abort()
  release(reference)
  await assert.rejects(work, { name: 'AbortError' })
  assert.deepEqual(paths, ['/api/bff/admin/operation-references?version=2'])
  assert.deepEqual(discovery, [true])
  assert.equal(effects, 0)
})
