import assert from 'node:assert/strict'
import { mock, test } from 'node:test'
import type { AdminConfirmationCredentials, AdminMutationIntent, AdminOperationReference } from '../../server/utils/admin-mutation-contract'

const clientUrl = new URL('../../server/utils/admin-mutation-client.ts', import.meta.url).href
const authserverUrl = new URL('../../server/utils/authserver.ts', import.meta.url).href
const clientIpUrl = new URL('../../server/utils/client-ip-request.ts', import.meta.url).href
const authClientUrl = new URL('../../server/utils/auth-client.ts', import.meta.url).href
const errorsUrl = new URL('../../server/utils/errors.ts', import.meta.url).href
const refreshUrl = new URL('../../server/utils/withTokenRefresh.ts', import.meta.url).href
const operationId = '00000000-0000-4000-8000-000000000003'
const targetId = '00000000-0000-4000-8000-000000000002'
const reference: AdminOperationReference = { operation_id: operationId, expires_at: '2026-12-15T12:05:00Z', tag: 'a'.repeat(64) }
const credentials: AdminConfirmationCredentials = { password: 'synthetic-password', totp_code: '123456' }
const proof = { proof_id: operationId, proof_secret: 'synthetic-proof-secret', expires_at: '2026-12-15T12:04:00Z' }
const cases: Array<{ intent: AdminMutationIntent; method: string; path: string; effect: Record<string, unknown> }> = [
  {
    intent: { action: 'change_role', target_user_id: targetId, expected_target: { assigned_role: 'user', status: 'active', email_verified: true, email: 'target@example.test' }, parameters: { previous_role: 'user', new_role: 'support' } },
    method: 'PATCH', path: `/admin/users/${targetId}/role`, effect: { previous_role: 'user', new_role: 'support' },
  },
  {
    intent: { action: 'suspend_account', target_user_id: targetId, expected_target: { assigned_role: 'user', status: 'active', email_verified: true, email: 'target@example.test' }, parameters: {} },
    method: 'POST', path: `/admin/users/${targetId}/suspend`, effect: {},
  },
  {
    intent: { action: 'disable_account', target_user_id: targetId, expected_target: { assigned_role: 'user', status: 'active', email_verified: true, email: 'target@example.test' }, parameters: {} },
    method: 'POST', path: `/admin/users/${targetId}/disable`, effect: {},
  },
  {
    intent: { action: 'reactivate_account', target_user_id: targetId, expected_target: { assigned_role: 'user', status: 'disabled', email_verified: true, email: 'target@example.test' }, parameters: {} },
    method: 'POST', path: `/admin/users/${targetId}/reactivate`, effect: {},
  },
]

test('account mutation client maps four intents to fixed Rust effects and keeps confirmation data out of effect requests', async () => {
  mock.module('h3', { namedExports: { createError: (input: Record<string, unknown>) => Object.assign(new Error(String(input.statusMessage)), input) } })
  mock.module(authserverUrl, { namedExports: {
    requireSession: async () => ({ id: 'actor-id', email: 'admin@example.test', accessToken: 'access-token-secret', refreshToken: 'refresh-token-secret' }),
    buildAuthServerUrl: (path: string) => `https://auth.example.test${path}`, clearBffSession: () => {},
  } })
  mock.module(clientIpUrl, { namedExports: { getCanonicalClientIp: () => ({ value: '127.0.0.1' }) } })
  mock.module(authClientUrl, { namedExports: { AuthErrorCode: { ACCESS_TOKEN_EXPIRED: 'ACCESS_TOKEN_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' } } })
  mock.module(errorsUrl, { namedExports: {
    BffErrorCode: { SESSION_EXPIRED: 'SESSION_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' },
    getH3ErrorMessage: (error: unknown) => error && typeof error === 'object' && 'statusMessage' in error ? (error as { statusMessage: string }).statusMessage : undefined,
  } })
  mock.module(refreshUrl, { namedExports: { withTokenRefresh: async (_event: unknown, session: { accessToken: string }, operation: (token: string) => Promise<unknown>) => operation(session.accessToken) } })

  const previousFetch = globalThis.fetch
  const calls: Array<{ url: string; init: RequestInit }> = []
  globalThis.fetch = async (input, init) => {
    calls.push({ url: String(input), init: init ?? {} })
    const isEffect = new URL(String(input)).pathname !== '/admin/confirmations'
    return new Response(JSON.stringify({ status: 'ok', data: isEffect ? { operation_id: operationId, outcome: 'committed' } : proof }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  try {
    const { createAdminMutationClient } = await import(clientUrl)
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- the isolated client test supplies only mocked H3 fields
    const event = { node: { req: { headers: {}, socket: { remoteAddress: '127.0.0.1' } } } } as never
    const client = await createAdminMutationClient(event)

    for (const item of cases) {
      calls.length = 0
      const result = await client.executeAccountMutation(item.intent, reference, credentials)
      assert.deepEqual(result, { operation_id: operationId, outcome: 'committed' })
      assert.equal(calls.length, 2)
      const [confirmation, effect] = calls
      assert.ok(confirmation && effect)
      assert.equal(new URL(confirmation.url).pathname, '/admin/confirmations')
      const confirmationBody = JSON.parse(String(confirmation.init.body))
      assert.equal(confirmationBody.operation_reference.tag, reference.tag)
      assert.equal(confirmationBody.password, credentials.password)
      assert.equal(confirmationBody.totp_code, credentials.totp_code)
      assert.equal(new URL(effect.url).pathname, item.path)
      assert.equal(effect.init.method, item.method)
      const headers = new Headers(effect.init.headers)
      assert.equal(headers.get('authorization'), 'Bearer access-token-secret')
      assert.equal(headers.get('content-type'), 'application/json')
      assert.equal(headers.get('x-auth-client-ip'), '127.0.0.1')
      const body = JSON.parse(String(effect.init.body))
      assert.deepEqual(body, {
        operation_id: operationId,
        expected_target: item.intent.expected_target,
        proof: { proof_id: operationId, proof_secret: proof.proof_secret },
        ...item.effect,
      })
      assert.equal(JSON.stringify(body).includes(reference.tag), false)
      assert.equal(JSON.stringify(body).includes(credentials.password), false)
      assert.equal(JSON.stringify(body).includes(credentials.totp_code), false)
      assert.equal(JSON.stringify(body).includes('refresh-token-secret'), false)
      assert.equal(headers.get('authorization')?.includes('refresh-token-secret'), false)
    }
  } finally {
    globalThis.fetch = previousFetch
    mock.restoreAll()
  }
})

test('malformed effect responses and transport failures are unknown and never replayed', async () => {
  mock.module('h3', { namedExports: { createError: (input: Record<string, unknown>) => Object.assign(new Error(String(input.statusMessage)), input) } })
  mock.module(authserverUrl, { namedExports: {
    requireSession: async () => ({ id: 'actor-id', email: 'admin@example.test', accessToken: 'access', refreshToken: 'refresh' }),
    buildAuthServerUrl: (path: string) => `https://auth.example.test${path}`, clearBffSession: () => {},
  } })
  mock.module(clientIpUrl, { namedExports: { getCanonicalClientIp: () => ({ value: '127.0.0.1' }) } })
  mock.module(authClientUrl, { namedExports: { AuthErrorCode: { ACCESS_TOKEN_EXPIRED: 'ACCESS_TOKEN_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' } } })
  mock.module(errorsUrl, { namedExports: { BffErrorCode: { SESSION_EXPIRED: 'SESSION_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' }, getH3ErrorMessage: () => undefined } })
  mock.module(refreshUrl, { namedExports: { withTokenRefresh: async (_event: unknown, session: { accessToken: string }, operation: (token: string) => Promise<unknown>) => operation(session.accessToken) } })
  const previousFetch = globalThis.fetch
  let count = 0
  let effectResponse: unknown = { status: 'ok', data: { operation_id: operationId, outcome: 'committed', extra: true } }
  globalThis.fetch = async (input) => {
    count++
    if (new URL(String(input)).pathname === '/admin/confirmations') return new Response(JSON.stringify({ status: 'ok', data: proof }), { status: 200 })
    if (effectResponse instanceof Error) throw effectResponse
    const errorCode = effectResponse && typeof effectResponse === 'object' && 'status' in effectResponse && (effectResponse as { status: string }).status === 'error'
      ? (effectResponse as { error?: { code?: string } }).error?.code : undefined
    const responseStatus = errorCode === 'ADMIN_RATE_LIMITED' ? 429 : errorCode === 'SESSION_EXPIRED' ? 401 : 200
    return new Response(JSON.stringify(effectResponse), { status: responseStatus, headers: errorCode === 'ADMIN_RATE_LIMITED' ? { 'Retry-After': '17' } : {} })
  }
  try {
    const { createAdminMutationClient, AdminMutationFailure }: typeof import('../../server/utils/admin-mutation-client') = await import(clientUrl)
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- the isolated client test supplies only mocked H3 fields
    const event = { node: { req: { headers: {}, socket: { remoteAddress: '127.0.0.1' } } } } as never
    const client = await createAdminMutationClient(event)
    const suspend = cases.find(item => item.intent.action === 'suspend_account')
    assert.ok(suspend)
    for (const response of [{ status: 'ok', data: { operation_id: operationId, outcome: 'committed', extra: true } }, new Error('transport interrupted')]) {
      effectResponse = response
      count = 0
      await assert.rejects(client.executeAccountMutation(suspend.intent, reference, credentials), (error: unknown) => error instanceof AdminMutationFailure && error.code === 'ADMIN_OUTCOME_UNKNOWN')
      assert.equal(count, 2)
    }
    effectResponse = { status: 'error', error: { code: 'ADMIN_RATE_LIMITED', message: 'Slow down' } }
    count = 0
    await assert.rejects(client.executeAccountMutation(suspend.intent, reference, credentials), (error: unknown) => {
      assert.equal(count, 2)
      assert.ok(error instanceof AdminMutationFailure)
      assert.equal(error.status, 429)
      assert.equal(error.code, 'ADMIN_RATE_LIMITED')
      assert.equal(error.retryAfter, 17)
      return true
    })
    effectResponse = { status: 'error', error: { code: 'SESSION_EXPIRED', message: 'Session expired' } }
    count = 0
    await assert.rejects(client.executeAccountMutation(suspend.intent, reference, credentials), (error: unknown) => {
      assert.equal(count, 2)
      assert.ok(error instanceof AdminMutationFailure)
      assert.equal(error.status, 401)
      assert.equal(error.code, 'SESSION_EXPIRED')
      return true
    })
  } finally {
    globalThis.fetch = previousFetch
    mock.restoreAll()
  }
})
