import assert from 'node:assert/strict'
import { mock, test } from 'node:test'
import {
  parseAdminAccountMutation,
  parseAdminOperationReference,
  parseAdminOperationReferenceV2,
} from '../../server/utils/admin-mutation-contract'

const actorId = '00000000-0000-4000-8000-000000000001'
const operationId = '00000000-0000-4000-8000-000000000003'
const targetId = '00000000-0000-4000-8000-000000000002'
const referenceV2 = {
  version: 2 as const,
  operation_id: operationId,
  expires_at: '2026-12-17T07:05:00Z',
  tag: 'a'.repeat(64),
}
const reference = {
  operation_id: operationId,
  expires_at: referenceV2.expires_at,
  tag: referenceV2.tag,
}
const expectedTarget = {
  assigned_role: 'user' as const,
  status: 'active' as const,
  email_verified: true,
  email: 'target@example.test',
}
const intent = {
  action: 'suspend_account' as const,
  target_user_id: targetId,
  expected_target: expectedTarget,
  parameters: {},
}
const credentials = { password: 'synthetic-password', totp_code: '123456' }
const proof = { proof_id: operationId, proof_secret: 'synthetic-proof', expires_at: '2026-12-17T07:04:00Z' }

function makeEvent(method: string, path: string, params: Record<string, string> = {}, headers: Record<string, string> = {}) {
  const chunks = path.includes('/resolve') && headers['test-body'] ? [Buffer.from(headers['test-body'])] : []
  const responseHeaders: Record<string, string> = {}
  const incoming = {
    url: path,
    headers,
    socket: { remoteAddress: '127.0.0.1' },
    iterator: () => {
      let read = false
      return {
        async next() {
          if (read || chunks.length === 0) return { done: true as const, value: undefined }
          read = true
          return { done: false as const, value: chunks[0] }
        },
        async return() { return { done: true as const, value: undefined } },
      }
    },
  }
  return {
    method,
    path,
    params,
    node: { req: incoming },
    responseHeaders,
    runtimeConfig: { public: { webUrl: 'https://web.example.test' } },
  }
}

test('BFF v2 adapters preserve strict opt-in, owned status and bodyless resolution contracts', async () => {
  const moduleUrl = (name: string) => new URL(`../../server/utils/${name}.ts`, import.meta.url).href
  const calls: { url: string; method: string; init?: RequestInit }[] = []
  const session = { id: actorId, email: 'admin@example.test', accessToken: 'access', refreshToken: 'refresh' }

  mock.module('h3', {
    namedExports: {
      createError: (input: Record<string, unknown>) => Object.assign(new Error(String(input.statusMessage)), input),
      defineEventHandler: (handler: (event: unknown) => unknown) => handler,
      getRequestHeader: (event: { node: { req: { headers: Record<string, string> } } }, name: string) =>
        event.node.req.headers[name.toLowerCase()],
      getRouterParam: (event: { params: Record<string, string> }, name: string) => event.params[name],
      setResponseHeader: (event: { responseHeaders: Record<string, string> }, name: string, value: string) => {
        event.responseHeaders[name.toLowerCase()] = value
      },
      setResponseStatus: (event: { responseStatus?: number; responseStatusMessage?: string }, status: number, message: string) => {
        event.responseStatus = status
        event.responseStatusMessage = message
      },
    },
  })
  mock.module(moduleUrl('authserver'), {
    namedExports: {
      requireSession: async () => ({ ...session }),
      buildAuthServerUrl: (path: string) => `https://auth.example.test${path}`,
      clearBffSession: () => {},
    },
  })
  mock.module(moduleUrl('authserver-transport'), {
    namedExports: { fetchAuthServer: (input: string | URL, init?: RequestInit) => fetch(input, init) },
  })
  mock.module(moduleUrl('client-ip-request'), { namedExports: { getCanonicalClientIp: () => ({ value: '127.0.0.1' }) } })
  mock.module(moduleUrl('auth-client'), {
    namedExports: {
      AuthErrorCode: { ACCESS_TOKEN_EXPIRED: 'ACCESS_TOKEN_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' },
      callAuthServer: async () => ({ id: actorId, email: 'admin@example.test' }),
    },
  })
  mock.module(moduleUrl('errors'), {
    namedExports: {
      BffErrorCode: { SESSION_EXPIRED: 'SESSION_EXPIRED', SESSION_REVOKED: 'SESSION_REVOKED' },
      getH3ErrorMessage: (error: unknown) => error && typeof error === 'object' && 'statusMessage' in error
        ? (error as { statusMessage: string }).statusMessage : undefined,
    },
  })
  mock.module(moduleUrl('withTokenRefresh'), {
    namedExports: {
      withTokenRefresh: async (_event: unknown, current: typeof session, operation: (token: string) => Promise<unknown>) =>
        operation(current.accessToken),
    },
  })
  mock.method(globalThis, 'fetch', async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input))
    calls.push({ url: url.pathname + url.search, method: init?.method ?? 'GET', init })
    if (url.pathname === '/admin/operation-references/v2') {
      return Response.json({ status: 'ok', data: referenceV2 })
    }
    if (url.pathname === '/admin/confirmations/v2') {
      return Response.json({ status: 'ok', data: proof })
    }
    if (url.pathname === `/admin/users/${targetId}/suspend`) {
      return Response.json({ status: 'ok', data: { operation_id: operationId, outcome: 'committed' } })
    }
    if (url.pathname === `/admin/operations/${operationId}/resolve`) {
      return Response.json({ status: 'ok', data: { operation_id: operationId, outcome: 'not_executed' } })
    }
    if (url.pathname === `/admin/operations/${operationId}`) {
      return url.search === '?version=2'
        ? Response.json({ status: 'ok', data: { operation_id: operationId, outcome: 'pending' } })
        : Response.json({ status: 'ok', data: { operation_id: operationId, outcome: 'unknown' } })
    }
    if (url.pathname === '/admin/operations') {
      return Response.json({ status: 'ok', data: {
        items: [{
          operation_id: operationId,
          status: url.searchParams.get('view') === 'recovery' ? 'prepared' : 'registered',
          registered_at: '2026-12-17T06:05:00Z',
          expires_at: referenceV2.expires_at,
        }],
        next_cursor: null,
      } })
    }
    return Response.json({ status: 'error', error: { code: 'ADMIN_INTERNAL_ERROR', message: 'unexpected path' } }, { status: 500 })
  })

  try {
    assert.deepEqual(parseAdminOperationReference(reference), reference)
    assert.deepEqual(parseAdminOperationReferenceV2(referenceV2), referenceV2)
    assert.equal(parseAdminOperationReference(referenceV2), null)
    assert.equal(parseAdminOperationReferenceV2({ ...referenceV2, extra: true }), null)

    const browserSubmission = { operation_reference: referenceV2, expected_target: expectedTarget, confirmation: credentials }
    assert.equal(parseAdminAccountMutation('suspend_account', targetId, browserSubmission), null)
    assert.deepEqual(parseAdminAccountMutation('suspend_account', targetId, browserSubmission, 2), {
      intent,
      reference,
      credentials,
    })
    assert.equal(parseAdminAccountMutation('suspend_account', targetId, {
      ...browserSubmission,
      operation_reference: reference,
    }, 2), null)

    const { createAdminMutationClient } = await import(moduleUrl('admin-mutation-client')) as typeof import('../../server/utils/admin-mutation-client')
    const client = await createAdminMutationClient(makeEvent('POST', '/api/bff/admin/operation-references?version=2') as never)
    assert.deepEqual(await client.prepare(intent, 2), referenceV2)
    const result = await client.executeAccountMutation(intent, reference, credentials, 2)
    assert.deepEqual(result, { operation_id: operationId, outcome: 'committed' })
    assert.deepEqual(calls.slice(0, 3).map(call => call.url), [
      '/admin/operation-references/v2',
      '/admin/confirmations/v2',
      `/admin/users/${targetId}/suspend`,
    ])
    assert.deepEqual(JSON.parse(String(calls[0]?.init?.body)), intent)
    assert.deepEqual(JSON.parse(String(calls[1]?.init?.body)), {
      action: intent.action,
      target_user_id: targetId,
      expected_target: expectedTarget,
      parameters: {},
      password: credentials.password,
      totp_code: credentials.totp_code,
      operation_reference: reference,
    })
    assert.equal(calls[2]?.init?.body && JSON.parse(String(calls[2]?.init?.body)).operation_id, operationId)
    assert.equal(calls[2]?.url.includes('?'), false)

    const { adminReadHandler } = await import(moduleUrl('admin-client')) as typeof import('../../server/utils/admin-client')
    const statusHandler = adminReadHandler('operation')
    const statusResponse = await statusHandler(makeEvent(
      'GET', `/api/bff/admin/operations/${operationId}?version=2`, { operationId },
    ) as never)
    assert.deepEqual(statusResponse, { operation_id: operationId, outcome: 'pending' })
    assert.equal(calls.at(-1)?.url, `/admin/operations/${operationId}?version=2`)

    const legacyStatus = await statusHandler(makeEvent(
      'GET', `/api/bff/admin/operations/${operationId}`, { operationId },
    ) as never)
    assert.deepEqual(legacyStatus, { operation_id: operationId, outcome: 'unknown' })
    assert.equal(calls.at(-1)?.url, `/admin/operations/${operationId}`)

    const beforeInvalidQuery = calls.length
    const invalidStatus = await statusHandler(makeEvent(
      'GET', `/api/bff/admin/operations/${operationId}?version=1`, { operationId },
    ) as never)
    assert.deepEqual(invalidStatus, { statusCode: 400, statusMessage: 'ADMIN_INVALID_REQUEST' })
    assert.equal(calls.length, beforeInvalidQuery)

    const ledgerHandler = adminReadHandler('operationLedger')
    const ledgerQuery = `version=2&limit=10&after_registered_at=2026-12-17T06%3A05%3A00Z&after_operation_id=${operationId}`
    const ledgerResponse = await ledgerHandler(makeEvent(
      'GET', `/api/bff/admin/operations?${ledgerQuery}`,
    ) as never)
    assert.deepEqual(ledgerResponse, {
      items: [{ operation_id: operationId, status: 'registered', registered_at: '2026-12-17T06:05:00Z', expires_at: referenceV2.expires_at }],
      next_cursor: null,
    })
    assert.equal(calls.at(-1)?.url, `/admin/operations?${ledgerQuery}`)
    assert.deepEqual(await ledgerHandler(makeEvent(
      'GET', '/api/bff/admin/operations?version=2&view=recovery&limit=10',
    ) as never), {
      items: [{
        operation_id: operationId, status: 'prepared',
        registered_at: '2026-12-17T06:05:00Z', expires_at: referenceV2.expires_at,
      }],
      next_cursor: null,
    })
    assert.equal(calls.at(-1)?.url, '/admin/operations?version=2&view=recovery&limit=10')
    const recoveryForwarded = calls.length
    for (const query of ['version=2&view=all', 'version=2&view=recovery&view=recovery']) {
      assert.deepEqual(await ledgerHandler(makeEvent(
        'GET', `/api/bff/admin/operations?${query}`,
      ) as never), { statusCode: 400, statusMessage: 'ADMIN_INVALID_REQUEST' })
    }
    assert.equal(calls.length, recoveryForwarded)
    const beforeDuplicateQuery = calls.length
    assert.deepEqual(await ledgerHandler(makeEvent(
      'GET', '/api/bff/admin/operations?version=2&version=2',
    ) as never), { statusCode: 400, statusMessage: 'ADMIN_INVALID_REQUEST' })
    assert.equal(calls.length, beforeDuplicateQuery)

    const { resolveAdminOperation } = await import(moduleUrl('admin-operation-resolution')) as typeof import('../../server/utils/admin-operation-resolution')
    const { adminMutationResponse } = await import(moduleUrl('admin-mutation-request')) as typeof import('../../server/utils/admin-mutation-request')
    const resolveEvent = makeEvent('POST', `/api/bff/admin/operations/${operationId}/resolve?version=2`, { operationId }, {
      origin: 'https://web.example.test', 'content-length': '0',
    })
    Reflect.set(globalThis, '__atlasTestRuntimeConfig', { public: { webUrl: 'https://web.example.test' } })
    const resolved = await adminMutationResponse(resolveEvent as never, () => resolveAdminOperation(resolveEvent as never, operationId))
    assert.deepEqual(resolved, { operation_id: operationId, outcome: 'not_executed' })
    assert.equal(resolveEvent.responseHeaders['cache-control'], 'private, no-store')
    const resolutionCall = calls.at(-1)
    assert.equal(resolutionCall?.url, `/admin/operations/${operationId}/resolve?version=2`)
    assert.equal(resolutionCall?.method, 'POST')
    assert.equal(resolutionCall?.init?.body, undefined)
    assert.equal(resolutionCall?.init?.cache, 'no-store')

    const beforeRejectedRequests = calls.length
    const invalidOrigin = makeEvent('POST', `/api/bff/admin/operations/${operationId}/resolve?version=2`, { operationId }, {
      origin: 'https://attacker.example.test', 'content-length': '0',
    })
    await assert.rejects(resolveAdminOperation(invalidOrigin as never, operationId), { status: 403, code: 'ADMIN_FORBIDDEN' })
    const declaredBody = makeEvent('POST', `/api/bff/admin/operations/${operationId}/resolve?version=2`, { operationId }, {
      origin: 'https://web.example.test', 'content-length': '1', 'test-body': 'x',
    })
    await assert.rejects(resolveAdminOperation(declaredBody as never, operationId), { status: 400, code: 'ADMIN_INVALID_REQUEST' })
    const streamedBody = makeEvent('POST', `/api/bff/admin/operations/${operationId}/resolve?version=2`, { operationId }, {
      origin: 'https://web.example.test', 'test-body': 'x',
    })
    await assert.rejects(resolveAdminOperation(streamedBody as never, operationId), { status: 400, code: 'ADMIN_INVALID_REQUEST' })
    const chunkedBody = makeEvent('POST', `/api/bff/admin/operations/${operationId}/resolve?version=2`, { operationId }, {
      origin: 'https://web.example.test', 'transfer-encoding': 'chunked',
    })
    await assert.rejects(resolveAdminOperation(chunkedBody as never, operationId), { status: 400, code: 'ADMIN_INVALID_REQUEST' })
    assert.equal(calls.length, beforeRejectedRequests)
  } finally {
    Reflect.deleteProperty(globalThis, '__atlasTestRuntimeConfig')
    mock.restoreAll()
  }
})
