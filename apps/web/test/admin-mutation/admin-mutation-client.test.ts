import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { mock, test } from 'node:test'
import type { AdminMutationClient } from '../../server/utils/admin-mutation-client'
import type { AdminConfirmationCredentials, AdminMutationIntent, AdminOperationReference } from '../../server/utils/admin-mutation-contract'
import { ADMIN_PENDING_OPERATION_KEY, createAdminOperationReconciliation } from '../../utils/admin-operation-reconciliation'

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

test('confirmation validates proof identity before dispatch and never retries uncertain work', async (t) => {
  let nextSession = { id: 'actor-id', email: 'admin@example.test', accessToken: 'access', refreshToken: 'refresh' }
  let rustResponse: unknown
  let rustStatus = 200
  let effectResponse: unknown
  let effectStatus = 200
  let fetchCount = 0
  const upstream = createServer((request, response) => {
    fetchCount++
    request.resume()
    const isEffect = request.url !== '/admin/confirmations'
    const body = isEffect ? effectResponse : rustResponse
    if (body instanceof Error) {
      response.destroy()
      return
    }
    response.writeHead(isEffect ? effectStatus : rustStatus, { 'Content-Type': 'application/json' })
    response.end(JSON.stringify(body))
  }).listen(0, '127.0.0.1')
  t.after(() => new Promise<void>((resolve, reject) => {
    upstream.close(error => error ? reject(error) : resolve())
  }))
  await once(upstream, 'listening')
  const address = upstream.address()
  assert.ok(address && typeof address !== 'string')
  mock.module('h3', {
    namedExports: {
      createError: (input: Record<string, unknown>) => Object.assign(new Error(String(input.statusMessage)), input),
    },
  })
  mock.module(authserverUrl, {
    namedExports: {
      requireSession: async () => ({ ...nextSession }),
      buildAuthServerUrl: (path: string) => `http://127.0.0.1:${address.port}${path}`,
      clearBffSession: () => {},
    },
  })
  mock.module(new URL('../../server/utils/authserver-transport.ts', import.meta.url).href, {
    namedExports: { fetchAuthServer: (input: string | URL, init?: RequestInit) => fetch(input, init) },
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
  try {
    const { AdminMutationFailure, createAdminMutationClient }: typeof import('../../server/utils/admin-mutation-client') = await import(clientUrl)
    // eslint-disable-next-line @typescript-eslint/consistent-type-assertions -- the isolated client test supplies only the H3 fields its mocked dependencies read
    const event = { node: { req: { headers: {}, socket: { remoteAddress: '127.0.0.1' } } } } as never

    let callbackCalls = 0
    const client: AdminMutationClient = await createAdminMutationClient(event)
    const confirmationUnavailable = 'ADMIN_CONFIRMATION_UNAVAILABLE'
    const rejectedConfirmations = [
      [200, { status: 'ok', data: { ...proof, proof_id: '00000000-0000-4000-8000-000000000004' } }, 502, confirmationUnavailable],
      [503, { status: 'error', error: { code: 'ADMIN_SERVICE_UNAVAILABLE', message: 'unavailable' } }, 503, confirmationUnavailable],
      [200, { status: 'ok', data: { proof_id: operationId } }, 502, confirmationUnavailable],
      [503, new Error('synthetic transport interruption'), 503, confirmationUnavailable],
      [500, { status: 'error', error: { code: 'ADMIN_INTERNAL_ERROR', message: 'unavailable' } }, 503, confirmationUnavailable],
      [409, { status: 'error', error: { code: 'ADMIN_OPERATION_CONFLICT', message: 'conflict' } }, 409, 'ADMIN_OPERATION_CONFLICT'],
      [503, { status: 'error', error: { code: 'ADMIN_OUTCOME_UNKNOWN', message: 'uncertain' } }, 503, confirmationUnavailable],
    ] as const
    for (const [upstreamStatus, response, status, code] of rejectedConfirmations) {
      fetchCount = 0
      rustStatus = upstreamStatus
      rustResponse = response
      await assert.rejects(
        client.withConfirmation(intent, reference, credentials, async () => {
          callbackCalls++
          return { operation_id: operationId, outcome: 'committed' }
        }),
        { code, status },
      )
      assert.equal(callbackCalls, 0)
      assert.equal(fetchCount, 1)
    }

    fetchCount = 0
    rustStatus = 200
    rustResponse = { status: 'ok', data: proof }
    await assert.rejects(
      client.withConfirmation(intent, reference, credentials, async () => {
        callbackCalls++
        throw new Error('synthetic ambiguous effect response')
      }),
      { code: 'ADMIN_OUTCOME_UNKNOWN', operationId, status: 503 },
    )
    assert.equal(callbackCalls, 1)
    assert.equal(fetchCount, 1)

    rustStatus = 200
    rustResponse = { status: 'ok', data: proof }
    effectStatus = 503
    for (const correlation of [{ operation_id: operationId }, {}]) {
      fetchCount = 0
      effectResponse = { status: 'error', error: { code: 'ADMIN_OUTCOME_UNKNOWN', message: 'uncertain', ...correlation } }
      await assert.rejects(
        client.executeAccountMutation(intent, reference, credentials),
        { code: 'ADMIN_OUTCOME_UNKNOWN', operationId, status: 503 },
      )
      assert.equal(fetchCount, 2)
    }

    for (const [upstreamStatus, response, code, id] of [
      [503, { status: 'error', error: { code: 'ADMIN_OPERATION_UNAVAILABLE', message: 'unavailable' } }, 'ADMIN_OPERATION_UNAVAILABLE', undefined],
      [503, { status: 'error', error: { code: 'ADMIN_SERVICE_UNAVAILABLE', message: 'unavailable' } }, 'ADMIN_SERVICE_UNAVAILABLE', undefined],
      [503, { message: 'Unavailable' }, 'ADMIN_OUTCOME_UNKNOWN', operationId],
      [500, { status: 'error', error: { code: 'ADMIN_OPERATION_UNAVAILABLE', message: 'unavailable' } }, 'ADMIN_OUTCOME_UNKNOWN', operationId],
    ] as const) {
      fetchCount = 0
      effectStatus = upstreamStatus
      effectResponse = response
      const stored = new Map<string, string>()
      const reconciliationReads: string[] = []
      const unknown = { operation_id: operationId, outcome: 'unknown' }
      const continuity = 'A'.repeat(43)
      const discoveryReads: string[] = []
      const resolverReads: string[] = []
      const operations = createAdminOperationReconciliation({
        storage: {
          getItem: key => stored.get(key) ?? null,
          setItem: (key, value) => { stored.set(key, value) },
          removeItem: key => { stored.delete(key) },
        },
        readFailure: (error) => {
          assert.ok(error instanceof AdminMutationFailure)
          assert.deepEqual({ code: error.code, status: error.status, operationId: error.operationId }, {
            code, status: 503, operationId: id,
          })
          return { code: error.code, status: error.status }
        },
        fetchStatus: async (requestedId) => { reconciliationReads.push(requestedId); return unknown },
        fetchDiscovery: async (cursor) => {
          discoveryReads.push(cursor?.operation_id ?? 'start')
          return { items: [], next_cursor: null }
        },
        resolveStatus: async (requestedId) => { resolverReads.push(requestedId); return unknown },
        invalidate: () => assert.fail('an uncommitted operation must not invalidate resources'),
        onSessionLoss: () => assert.fail('an execution rejection or uncertainty does not imply session loss'),
        delay: async () => {},
      })
      operations.setAuthorityScope(nextSession.id)
      operations.setSessionContinuity(continuity)
      const impact = { action: intent.action, targetId: intent.target_user_id } as const
      const send = () => client.executeAccountMutation(intent, reference, credentials)
      const result = operations.submit(operationId, impact, send)
      if (code === 'ADMIN_OPERATION_UNAVAILABLE') {
        await assert.rejects(result, { code, status: 503 })
        assert.equal(stored.size, 0)
        assert.equal(operations.pending.value, null)
        assert.deepEqual(reconciliationReads, [])
        assert.deepEqual(discoveryReads, [])
        assert.deepEqual(resolverReads, [])
      } else {
        assert.deepEqual(await result, unknown)
        assert.deepEqual(reconciliationReads, [])
        assert.deepEqual(discoveryReads, [])
        assert.deepEqual(resolverReads, [])
        assert.equal(stored.get(ADMIN_PENDING_OPERATION_KEY), JSON.stringify({ operation_id: operationId, session_continuity: continuity }))
        await assert.rejects(operations.submit(operationId, impact, send), /unresolved/)
        assert.deepEqual(await operations.reconcile(), unknown)
        assert.deepEqual(reconciliationReads, [operationId, operationId, operationId])
        assert.deepEqual(discoveryReads, [])
        assert.deepEqual(resolverReads, [])
      }
      assert.equal(fetchCount, 2)
    }

    fetchCount = 0
    const canonicalId = '0000000a-0000-4000-8000-000000000003'
    rustResponse = { status: 'ok', data: { ...proof, proof_id: canonicalId } }
    const result = await client.withConfirmation(intent, { ...reference, operation_id: canonicalId.toUpperCase() },
      credentials, async (receivedProof) => {
        assert.equal(receivedProof.proof_id, canonicalId)
        return { operation_id: canonicalId, outcome: 'committed' }
      })
    assert.deepEqual(result, { operation_id: canonicalId, outcome: 'committed' })
    assert.equal(fetchCount, 1)
  } finally {
    mock.restoreAll()
    nextSession = { id: 'actor-id', email: 'admin@example.test', accessToken: 'access', refreshToken: 'refresh' }
  }
})
