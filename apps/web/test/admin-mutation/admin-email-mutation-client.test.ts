import assert from 'node:assert/strict'
import { mock, test } from 'node:test'
import { parseAdminEmailMutation, type AdminEmailMutationAction } from '../../server/utils/admin-mutation-contract'

const operationId = '00000000-0000-4000-8000-000000000003'
const targetId = '00000000-0000-4000-8000-000000000002'
const submission = {
  operation_reference: { operation_id: operationId, expires_at: '2026-12-15T12:05:00Z', tag: 'a'.repeat(64) },
  expected_target: { assigned_role: 'user', status: 'active', email_verified: false, email: 'target@example.test' },
  confirmation: { password: 'synthetic-password', totp_code: '123456' },
} as const
const proof = { proof_id: operationId, proof_secret: 'synthetic-proof', expires_at: '2026-12-15T12:04:00Z' }
const receipt = { operation_id: operationId, acceptance: 'durable', dispatch_state: 'pending' }
const cases: [AdminEmailMutationAction, string][] = [
  ['send_password_recovery_email', 'password-recovery'],
  ['resend_email_verification', 'email-verification'],
]

test('email submissions bind the fixed action and URL target and accept no recipient override', () => {
  for (const [action] of cases) {
    const parsed = parseAdminEmailMutation(action, targetId, submission)
    assert.deepEqual(parsed?.intent, {
      action, target_user_id: targetId, expected_target: submission.expected_target, parameters: {},
    })
    assert.equal(parseAdminEmailMutation(action, undefined, submission), null)
    assert.equal(parseAdminEmailMutation(action, targetId, { ...submission, email: 'other@example.test' }), null)
    assert.equal(parseAdminEmailMutation(action, targetId, { ...submission, target_user_id: targetId }), null)
    assert.equal(parseAdminEmailMutation(action, targetId, { ...submission, confirmation: { ...submission.confirmation, proof } }), null)
  }
})

test('email effects require the exact Rust 202 receipt and never replay ambiguous results', async () => {
  const moduleUrl = (name: string) => new URL(`../../server/utils/${name}.ts`, import.meta.url).href
  mock.module('h3', { namedExports: { createError: (value: object) => Object.assign(new Error(), value) } })
  mock.module(moduleUrl('authserver'), { namedExports: {
    requireSession: async () => ({ id: targetId, email: 'actor@example.test', accessToken: 'access', refreshToken: 'refresh' }),
    buildAuthServerUrl: (path: string) => `https://auth.example.test${path}`,
    clearBffSession: () => {},
  } })
  mock.module(moduleUrl('client-ip-request'), { namedExports: { getCanonicalClientIp: () => ({ value: '127.0.0.1' }) } })
  mock.module(moduleUrl('auth-client'), { namedExports: { AuthErrorCode: { ACCESS_TOKEN_EXPIRED: 'ACCESS_TOKEN_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' } } })
  mock.module(moduleUrl('errors'), { namedExports: {
    BffErrorCode: { SESSION_EXPIRED: 'SESSION_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' },
    getH3ErrorMessage: () => undefined,
  } })
  mock.module(moduleUrl('withTokenRefresh'), { namedExports: {
    withTokenRefresh: async (_event: unknown, _session: unknown, operation: (token: string) => Promise<unknown>) => operation('access'),
  } })

  const calls: { path: string; init?: RequestInit }[] = []
  let effectStatus = 202
  let effectBody: unknown = { status: 'ok', data: receipt }
  mock.method(globalThis, 'fetch', async (input: string, init?: RequestInit) => {
    const path = new URL(input).pathname
    calls.push({ path, init })
    if (path === '/admin/confirmations') return Response.json({ status: 'ok', data: proof })
    if (effectBody instanceof Error) throw effectBody
    return Response.json(effectBody, { status: effectStatus })
  })
  try {
    const { createAdminMutationClient, AdminMutationFailure }: typeof import('../../server/utils/admin-mutation-client') = await import(moduleUrl('admin-mutation-client'))
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- only the mocked H3 fields are needed
    const client = await createAdminMutationClient({ node: { req: { headers: {}, socket: { remoteAddress: '127.0.0.1' } } } } as never)

    for (const [action, suffix] of cases) {
      const input = parseAdminEmailMutation(action, targetId, submission)
      assert.ok(input)
      const result = await client.executeEmailMutation(input.intent, input.reference, input.credentials)
      assert.deepEqual(result, receipt)
      const path = `/admin/users/${targetId}/${suffix}`
      assert.deepEqual(calls.map(item => item.path), ['/admin/confirmations', path])
      assert.equal(calls[1]?.init?.method, 'POST')
      assert.deepEqual(JSON.parse(String(calls[1]?.init?.body)), {
        operation_id: operationId,
        expected_target: submission.expected_target,
        proof: { proof_id: operationId, proof_secret: proof.proof_secret },
      })
      calls.length = 0
    }

    const input = parseAdminEmailMutation('send_password_recovery_email', targetId, submission)
    assert.ok(input)
    for (const [status, body] of [
      [200, { status: 'ok', data: receipt }],
      [202, { status: 'ok', data: { operation_id: operationId, outcome: 'committed' } }],
      [202, { status: 'ok', data: { ...receipt, dispatch_state: 'submitted' } }],
      [202, { status: 'ok', data: { ...receipt, operation_id: targetId } }],
      [202, new Error('response lost')],
    ] as const) {
      effectStatus = status
      effectBody = body
      await assert.rejects(
        client.executeEmailMutation(input.intent, input.reference, input.credentials),
        error => error instanceof AdminMutationFailure && error.code === 'ADMIN_OUTCOME_UNKNOWN' && error.operationId === operationId,
      )
      assert.equal(calls.length, 2)
      calls.length = 0
    }

    effectStatus = 503
    effectBody = { status: 'error', error: { code: 'ADMIN_OPERATION_UNAVAILABLE', message: 'unavailable' } }
    await assert.rejects(
      client.executeEmailMutation(input.intent, input.reference, input.credentials),
      error => error instanceof AdminMutationFailure && error.code === 'ADMIN_OPERATION_UNAVAILABLE' && error.operationId === undefined,
    )
    assert.equal(calls.length, 2)
  } finally {
    mock.restoreAll()
  }
})
