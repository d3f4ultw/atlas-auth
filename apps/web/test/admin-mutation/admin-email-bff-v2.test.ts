import assert from 'node:assert/strict'
import { mock, test } from 'node:test'

const operationId = '00000000-0000-4000-8000-000000000003'
const targetId = '00000000-0000-4000-8000-000000000002'
const reference = {
  version: 2,
  operation_id: operationId,
  expires_at: '2026-12-19T12:05:00Z',
  tag: 'a'.repeat(64),
}
const receipt = { operation_id: operationId, acceptance: 'durable', dispatch_state: 'pending' }
const expectedTarget = {
  assigned_role: 'user',
  status: 'active',
  email_verified: false,
  email: 'target@example.test',
}
const confirmation = { password: 'synthetic-password', totp_code: '123456' }

function makeEvent(path: string, body: unknown, actionTargetId = targetId) {
  const responseHeaders: Record<string, string> = {}
  let responseStatus = 200
  const json = Buffer.from(JSON.stringify(body))
  let read = false
  return {
    method: 'POST',
    path,
    params: { id: actionTargetId },
    node: {
      req: {
        url: path,
        headers: {
          origin: 'https://web.example.test',
          'content-type': 'application/json',
          'content-length': String(json.byteLength),
        },
        socket: { remoteAddress: '127.0.0.1' },
        iterator: () => ({
          async next() {
            if (read) return { done: true as const, value: undefined }
            read = true
            return { done: false as const, value: json }
          },
          async return() { return { done: true as const, value: undefined } },
        }),
      },
    },
    runtimeConfig: { public: { webUrl: 'https://web.example.test' } },
    responseHeaders,
    get responseStatus() { return responseStatus },
    setResponseStatus(status: number) { responseStatus = status },
  }
}

test('versioned email BFF routes bind the URL target, select the fixed action, and pass v2 to the client', async () => {
  const moduleUrl = (name: string) => new URL(`../../server/utils/${name}.ts`, import.meta.url).href
  const calls: Array<{ action: string; intent: unknown; reference: unknown; credentials: unknown; version?: 2 }> = []
  mock.module('h3', {
    namedExports: {
      defineEventHandler: (handler: (event: unknown) => unknown) => handler,
      getRequestHeader: (event: { node: { req: { headers: Record<string, string> } } }, name: string) =>
        event.node.req.headers[name.toLowerCase()],
      getRouterParam: (event: { params: Record<string, string> }, name: string) => event.params[name],
      setResponseHeader: (event: { responseHeaders: Record<string, string> }, name: string, value: string) => {
        event.responseHeaders[name.toLowerCase()] = value
      },
      setResponseStatus: (event: { setResponseStatus(status: number): void }, status: number) => event.setResponseStatus(status),
    },
  })
  mock.module(moduleUrl('admin-mutation-client'), {
    namedExports: {
      AdminMutationFailure: class AdminMutationFailure extends Error {
        status: number
        code: string
        retryAfter?: string
        operationId?: string
        constructor(status: number, code: string) { super(code); this.status = status; this.code = code }
      },
      createAdminMutationClient: async () => ({
        executeEmailMutation: async (intent: unknown, usedReference: unknown, credentials: unknown, version?: 2) => {
          const action = (intent as { action: string }).action
          calls.push({ action, intent, reference: usedReference, credentials, version })
          return receipt
        },
      }),
    },
  })

  try {
    ;(globalThis as typeof globalThis & { __atlasTestRuntimeConfig: unknown }).__atlasTestRuntimeConfig = {
      public: { webUrl: 'https://web.example.test' },
    }
    const { adminEmailMutationHandler }: typeof import('../../server/utils/admin-email-mutation-handler') =
      await import(moduleUrl('admin-email-mutation-handler'))
    const cases = [
      ['send_password_recovery_email', 'password-recovery'],
      ['resend_email_verification', 'email-verification'],
    ] as const
    for (const [action, route] of cases) {
      const event = makeEvent(`/api/bff/admin/users/${targetId}/${route}?version=2`, {
        operation_reference: reference,
        expected_target: expectedTarget,
        confirmation,
      })
      const result = await adminEmailMutationHandler(action)(event as never)
      assert.deepEqual(result, receipt)
      assert.equal(event.responseStatus, 202)
      assert.match(event.responseHeaders['cache-control'] ?? '', /private/i)
      assert.match(event.responseHeaders['cache-control'] ?? '', /no-store/i)
      assert.deepEqual(calls.at(-1), {
        action,
        intent: {
          action,
          target_user_id: targetId,
          expected_target: expectedTarget,
          parameters: {},
        },
        reference: {
          operation_id: operationId,
          expires_at: reference.expires_at,
          tag: reference.tag,
        },
        credentials: confirmation,
        version: 2,
      })
    }
    assert.equal(calls.length, 2)
  } finally {
    mock.restoreAll()
  }
})

test('versioned email BFF routes reject malformed version and operation reference before client dispatch', async () => {
  const moduleUrl = (name: string) => new URL(`../../server/utils/${name}.ts`, import.meta.url).href
  let clientCreated = false
  mock.module('h3', {
    namedExports: {
      defineEventHandler: (handler: (event: unknown) => unknown) => handler,
      getRequestHeader: (event: { node: { req: { headers: Record<string, string> } } }, name: string) =>
        event.node.req.headers[name.toLowerCase()],
      getRouterParam: (event: { params: Record<string, string> }, name: string) => event.params[name],
      setResponseHeader: (event: { responseHeaders: Record<string, string> }, name: string, value: string) => {
        event.responseHeaders[name.toLowerCase()] = value
      },
      setResponseStatus: (event: { setResponseStatus(status: number): void }, status: number) => event.setResponseStatus(status),
    },
  })
  mock.module(moduleUrl('admin-mutation-client'), {
    namedExports: {
      AdminMutationFailure: class AdminMutationFailure extends Error {
        status: number
        code: string
        constructor(status: number, code: string) { super(code); this.status = status; this.code = code }
      },
      createAdminMutationClient: async () => { clientCreated = true; return {} },
    },
  })
  try {
    ;(globalThis as typeof globalThis & { __atlasTestRuntimeConfig: unknown }).__atlasTestRuntimeConfig = {
      public: { webUrl: 'https://web.example.test' },
    }
    const { adminEmailMutationHandler }: typeof import('../../server/utils/admin-email-mutation-handler') =
      await import(moduleUrl('admin-email-mutation-handler'))
    const malformedVersion = makeEvent(`/api/bff/admin/users/${targetId}/password-recovery?version=3`, {})
    await adminEmailMutationHandler('send_password_recovery_email')(malformedVersion as never)
    assert.equal(malformedVersion.responseStatus, 400)
    assert.equal(clientCreated, false)

    const malformedReference = makeEvent(`/api/bff/admin/users/${targetId}/password-recovery?version=2`, {
      operation_reference: { ...reference, version: 1 }, expected_target: expectedTarget, confirmation,
    })
    await adminEmailMutationHandler('send_password_recovery_email')(malformedReference as never)
    assert.equal(malformedReference.responseStatus, 400)
    assert.equal(clientCreated, false)
  } finally {
    mock.restoreAll()
  }
})
