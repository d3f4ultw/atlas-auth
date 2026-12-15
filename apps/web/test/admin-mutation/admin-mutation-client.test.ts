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
const reference: AdminOperationReference = { operation_id: operationId, expires_at: '2026-12-15T12:05:00Z', tag: 'a'.repeat(64) }
const intent: AdminMutationIntent = {
  action: 'suspend_account',
  target_user_id: '00000000-0000-4000-8000-000000000002',
  expected_target: { assigned_role: 'user', status: 'active', email_verified: true, email: 'target@example.test' },
  parameters: {},
}
const credentials: AdminConfirmationCredentials = { password: 'synthetic-password', totp_code: '123456' }
const proof = { proof_id: operationId, proof_secret: 'synthetic-proof-secret', expires_at: '2026-12-15T12:04:00Z' }

test('confirmation validates proof identity before dispatch and never retries uncertain work', async () => {
  let nextSession = { id: 'actor-id', email: 'admin@example.test', accessToken: 'access', refreshToken: 'refresh' }
  let rustResponse: unknown
  let fetchCount = 0
  mock.module('h3', {
    namedExports: {
      createError: (input: Record<string, unknown>) => Object.assign(new Error(String(input.statusMessage)), input),
    },
  })
  mock.module(authserverUrl, {
    namedExports: {
      requireSession: async () => ({ ...nextSession }),
      buildAuthServerUrl: (path: string) => `https://auth.example.test${path}`,
      clearBffSession: () => {},
    },
  })
  mock.module(clientIpUrl, { namedExports: { getCanonicalClientIp: () => ({ value: '127.0.0.1' }) } })
  mock.module(authClientUrl, { namedExports: { AuthErrorCode: { ACCESS_TOKEN_EXPIRED: 'ACCESS_TOKEN_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' } } })
  mock.module(errorsUrl, {
    namedExports: {
      BffErrorCode: { SESSION_EXPIRED: 'SESSION_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' },
      getH3ErrorMessage: (error: unknown) => error && typeof error === 'object' && 'statusMessage' in error
        ? (error as { statusMessage: string }).statusMessage : undefined,
    },
  })
  mock.module(refreshUrl, {
    namedExports: {
      withTokenRefresh: async (_event: unknown, session: typeof nextSession, operation: (token: string) => Promise<unknown>) => operation(session.accessToken),
    },
  })
  const previousFetch = globalThis.fetch
  globalThis.fetch = async () => {
    fetchCount++
    if (rustResponse instanceof Error) throw rustResponse
    return new Response(JSON.stringify(rustResponse), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  try {
    const { createAdminMutationClient } = await import(clientUrl)
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- the isolated client test supplies only the H3 fields its mocked dependencies read
    const event = { node: { req: { headers: {}, socket: { remoteAddress: '127.0.0.1' } } } } as never

    rustResponse = { status: 'ok', data: { ...proof, proof_id: '00000000-0000-4000-8000-000000000004' } }
    let callbackCalls = 0
    const client = await createAdminMutationClient(event)
    await assert.rejects(
      client.withConfirmation(intent, reference, credentials, async () => {
        callbackCalls++
        return { operation_id: operationId, outcome: 'committed' }
      }),
      (error: unknown) => Boolean(error && typeof error === 'object' && 'status' in error && (error as { status: number }).status === 502),
    )
    assert.equal(callbackCalls, 0)
    assert.equal(fetchCount, 1)

    fetchCount = 0
    rustResponse = { status: 'ok', data: { proof_id: operationId } }
    await assert.rejects(
      client.withConfirmation(intent, reference, credentials, async () => {
        callbackCalls++
        return { operation_id: operationId, outcome: 'committed' }
      }),
      (error: unknown) => Boolean(error && typeof error === 'object' && 'status' in error && (error as { status: number }).status === 502),
    )
    assert.equal(callbackCalls, 0)
    assert.equal(fetchCount, 1)

    fetchCount = 0
    rustResponse = new Error('synthetic transport interruption')
    await assert.rejects(
      client.withConfirmation(intent, reference, credentials, async () => {
        callbackCalls++
        return { operation_id: operationId, outcome: 'committed' }
      }),
    )
    assert.equal(callbackCalls, 0)
    assert.equal(fetchCount, 1)

    fetchCount = 0
    rustResponse = { status: 'ok', data: proof }
    await assert.rejects(
      client.withConfirmation(intent, reference, credentials, async () => {
        callbackCalls++
        throw new Error('synthetic ambiguous effect response')
      }),
      (error: unknown) => Boolean(error && typeof error === 'object' && 'code' in error && (error as { code: string }).code === 'ADMIN_OUTCOME_UNKNOWN'),
    )
    assert.equal(callbackCalls, 1)
    assert.equal(fetchCount, 1)
  } finally {
    globalThis.fetch = previousFetch
    mock.restoreAll()
    nextSession = { id: 'actor-id', email: 'admin@example.test', accessToken: 'access', refreshToken: 'refresh' }
  }
})
