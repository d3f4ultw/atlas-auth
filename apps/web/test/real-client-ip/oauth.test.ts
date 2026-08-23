import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  extractCanonicalClientIp,
  isClientIpBoundaryError,
  parseBffClientIpConfig,
  type ClientIpRequestEvent,
} from '../../server/utils/client-ip-request'
import { buildAuthServerHeaders } from '../../server/utils/auth-client-headers'
import { isOAuthCallbackResponse } from '../../server/utils/auth-validators'
import { resolvePostAuthRoute } from '../../utils/post-auth-route'
import { extractFunctionBody, readWebSource, transpileTs } from '../logout-session-sync/helpers'

type HeaderValue = string | readonly string[] | undefined
type FakeEvent = ClientIpRequestEvent & {
  readonly query: Readonly<Record<string, unknown>>
}
type FetchCall = { readonly url: string; readonly init: RequestInit }
type Redirect = { readonly location: string; readonly status: number }
type RouteHandler = (event: FakeEvent) => Promise<unknown>
type RouteKind = 'initiation' | 'callback'

class FakeBffError extends Error { override readonly name = 'FakeBffError'; constructor(readonly statusCode: number, readonly statusMessage: string) { super(statusMessage) } }

const FORGED_HEADERS: Readonly<Record<string, string>> = {
  'cf-connecting-ip': '203.0.113.10',
  'x-forwarded-for': '203.0.113.11, 203.0.113.12',
  'x-real-ip': '203.0.113.13',
  forwarded: 'for=203.0.113.14',
  'x-auth-client-ip': '203.0.113.15',
}

const CALLBACK_PAYLOAD = {
  user: { id: 'user-1', email: 'user@example.com', name: 'User' },
  session: {
    id: 'session-1',
    user_id: 'user-1',
    expires_at: '2030-01-01T00:00:00.000Z',
    created_at: '2026-07-29T00:00:00.000Z',
  },
  tokens: { access_token: 'access-token', refresh_token: 'refresh-token' },
}

function makeEvent(
  peer: string | undefined,
  headers: Readonly<Record<string, HeaderValue>> = FORGED_HEADERS,
  query: Readonly<Record<string, unknown>> = {},
): FakeEvent {
  return {
    node: { req: { headers, socket: { remoteAddress: peer } } },
    query,
  }
}

function makeResponse(status: number, payload: unknown, location?: string): object {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(location ? { location } : {}),
    json: async () => payload,
  }
}

function evaluateRoute(
  kind: RouteKind,
  config: ReturnType<typeof parseBffClientIpConfig>,
  calls: FetchCall[],
  response: object,
  redirects: Redirect[],
  sessionCorrelationIds: string[],
  postAuthRoute: unknown = undefined,
): RouteHandler {
  const relativePath = kind === 'initiation'
    ? 'server/api/bff/auth/oauth/google.get.ts'
    : 'server/api/bff/auth/oauth/google/callback.get.ts'
  const snippet = transpileTs(extractFunctionBody(readWebSource(relativePath), 'defineEventHandler'))
  const scope: Readonly<Record<string, unknown>> = {
    defineEventHandler: (handler: RouteHandler) => handler,
    buildAuthServerUrl: (path: string) => `http://auth.test${path}`,
    buildAuthServerHeaders,
    getCanonicalClientIp: (event: ClientIpRequestEvent) => extractCanonicalClientIp(event, config),
    isClientIpBoundaryError,
    BffErrorCode: { RATE_LIMITED: 'RATE_LIMITED', SERVER_ERROR: 'SERVER_ERROR' },
    getH3ErrorMessage: (error: unknown) => error instanceof FakeBffError ? error.statusMessage : undefined,
    sendBffError: (_event: FakeEvent, code: string, status: number): never => {
      throw new FakeBffError(status, code)
    },
    sendRedirect: (_event: FakeEvent, location: string, status: number) => {
      const redirect = { location, status }
      redirects.push(redirect)
      return redirect
    },
    fetch: async (url: string, init: RequestInit): Promise<object> => {
      calls.push({ url, init })
      return response
    },
    getQuery: (event: FakeEvent) => event.query,
    getRequestHeader: (event: FakeEvent, name: string) => {
      const value = event.node.req.headers[name.toLowerCase()]
      return typeof value === 'string' ? value : undefined
    },
    isOAuthCallbackResponse,
    resolvePostAuthRoute,
    useRuntimeConfig: () => ({ public: { postAuthRoute } }),
    emitTiming: () => undefined,
    genCorrelationId: () => 'correlation-test',
    finalizeBffSession: async (_event: FakeEvent, _user: unknown, _tokens: unknown, options: { correlationId?: string }) => {
      const correlationId = options.correlationId
      if (!correlationId) throw new Error('missing OAuth correlation ID')
      sessionCorrelationIds.push(correlationId)
    },
    setChallengeCookie: () => undefined,
  }
  const names = Object.keys(scope)
  const factory = Function(...names, `return (${snippet.trim().replace(/;$/, '')})`)
  const candidate = factory(...names.map(name => scope[name]))
  if (typeof candidate !== 'function') {
    throw new TypeError(`OAuth ${kind} source did not evaluate to a route handler`)
  }
  return candidate
}

function assertSanitizedHeaders(call: FetchCall, expectedIp: string): Headers {
  const headers = new Headers(call.init.headers)
  assert.equal(headers.get('x-auth-client-ip'), expectedIp)
  assert.equal([...headers.keys()].filter(name => name === 'x-auth-client-ip').length, 1)
  for (const name of Object.keys(FORGED_HEADERS).filter(name => name !== 'x-auth-client-ip')) {
    assert.equal(headers.has(name), false, name)
  }
  return headers
}

function firstCall(calls: readonly FetchCall[]): FetchCall {
  const call = calls[0]
  assert.ok(call)
  return call
}

function trustedConfig(): ReturnType<typeof parseBffClientIpConfig> {
  return parseBffClientIpConfig(
    { clientIpMode: 'trusted-header', trustedIngressCidrs: '198.51.100.0/24' },
    'production',
  )
}

test('OAuth initiation forwards one canonical IP and preserves the upstream redirect contract', async () => {
  // Given: a trusted ingress peer and forged public/internal client-IP headers.
  const calls: FetchCall[] = []
  const redirects: Redirect[] = []
  const handler = evaluateRoute(
    'initiation',
    trustedConfig(),
    calls,
    makeResponse(302, undefined, 'https://accounts.google.test/consent'),
    redirects,
    [],
  )

  // When: the manual initiation route forwards the OAuth request.
  const result = await handler(makeEvent('198.51.100.7'))

  // Then: only the normalized trusted header reaches AuthServer and the BFF emits its 302.
  assert.deepEqual(result, { location: 'https://accounts.google.test/consent', status: 302 })
  assert.deepEqual(redirects, [result])
  assert.equal(calls.length, 1)
  const call = firstCall(calls)
  assert.equal(call.url, 'http://auth.test/auth/oauth/google')
  const headers = assertSanitizedHeaders(call, '203.0.113.10')
  assert.equal(headers.get('accept'), 'application/json')
  assert.equal(call.init.redirect, 'manual')
})

test('OAuth callback forwards canonical IP, correlation ID, User-Agent, query, and response semantics', async () => {
  // Given: a trusted ingress peer, forged headers, and the normal callback query.
  const calls: FetchCall[] = []
  const redirects: Redirect[] = []
  const sessionCorrelationIds: string[] = []
  const handler = evaluateRoute(
    'callback',
    trustedConfig(),
    calls,
    makeResponse(200, CALLBACK_PAYLOAD),
    redirects,
    sessionCorrelationIds,
  )
  const event = makeEvent(
    '198.51.100.7',
    { ...FORGED_HEADERS, 'user-agent': 'oauth-browser-agent' },
    { code: 'code/value', state: 'state value' },
  )

  // When: the callback route forwards the code and state to AuthServer.
  const result = await handler(event)

  // Then: metadata and query encoding remain intact while the canonical IP is sanitized.
  assert.deepEqual(result, { location: '/dashboard', status: 302 })
  assert.equal(calls.length, 1)
  assert.equal(
    firstCall(calls).url,
    'http://auth.test/auth/oauth/google/callback?code=code%2Fvalue&state=state%20value',
  )
  const call = firstCall(calls)
  const headers = assertSanitizedHeaders(call, '203.0.113.10')
  assert.equal(headers.get('accept'), 'application/json')
  assert.equal(headers.get('user-agent'), 'oauth-browser-agent')
  assert.equal(headers.get('x-correlation-id'), 'correlation-test')
  assert.equal(call.init.method, 'GET')
  assert.equal(call.init.body, undefined)
  assert.deepEqual(sessionCorrelationIds, ['correlation-test'])
})

test('OAuth callback uses a configured internal post-auth route after creating the session', async () => {
  const calls: FetchCall[] = []
  const redirects: Redirect[] = []
  const sessionCorrelationIds: string[] = []
  const handler = evaluateRoute(
    'callback',
    trustedConfig(),
    calls,
    makeResponse(200, CALLBACK_PAYLOAD),
    redirects,
    sessionCorrelationIds,
    '/home',
  )

  const result = await handler(makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'code', state: 'state' }))

  assert.deepEqual(sessionCorrelationIds, ['correlation-test'])
  assert.deepEqual(result, { location: '/home', status: 302 })
  assert.deepEqual(redirects, [result])
})

test('OAuth callback falls back to /dashboard for an invalid configured route', async () => {
  const handler = evaluateRoute(
    'callback',
    trustedConfig(),
    [],
    makeResponse(200, CALLBACK_PAYLOAD),
    [],
    [],
    'https://evil.example',
  )

  const result = await handler(makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'code', state: 'state' }))

  assert.deepEqual(result, { location: '/dashboard', status: 302 })
})

test('OAuth callback errors never use the configured post-auth route', async () => {
  const missingQueryHandler = evaluateRoute(
    'callback',
    trustedConfig(),
    [],
    makeResponse(200, CALLBACK_PAYLOAD),
    [],
    [],
    '/home',
  )
  const upstreamErrorHandler = evaluateRoute(
    'callback',
    trustedConfig(),
    [],
    makeResponse(500, { error: 'upstream failure' }),
    [],
    [],
    '/home',
  )

  assert.deepEqual(await missingQueryHandler(makeEvent('198.51.100.7', FORGED_HEADERS)), {
    location: '/login?error=oauth',
    status: 302,
  })
  assert.deepEqual(await upstreamErrorHandler(makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'code', state: 'state' })), {
    location: '/login?error=oauth',
    status: 302,
  })
})

test('explicit local development uses only the direct peer for manual OAuth initiation', async () => {
  // Given: explicit local mode with a forged proxy/header identity.
  const calls: FetchCall[] = []
  const handler = evaluateRoute(
    'initiation',
    parseBffClientIpConfig({ clientIpMode: 'local-development', trustedIngressCidrs: '' }, 'development'),
    calls,
    makeResponse(302, undefined, 'https://accounts.google.test/consent'),
    [],
    [],
  )

  // When: the route forwards the request from the local peer.
  await handler(makeEvent('192.0.2.9'))

  // Then: the forged CF/XFF/internal values cannot replace the direct peer.
  assert.equal(calls.length, 1)
  assertSanitizedHeaders(firstCall(calls), '192.0.2.9')
})

for (const kind of ['initiation', 'callback'] as const) {
  for (const [label, peer, clientHeader] of [
    ['missing forwarded IP', '198.51.100.7', undefined],
    ['multi-value forwarded IP', '198.51.100.7', ['192.0.2.7', '192.0.2.8']],
    ['comma-separated forwarded IP', '198.51.100.7', '192.0.2.7,198.51.100.8'],
    ['malformed forwarded IP', '198.51.100.7', 'not-an-ip'],
    ['untrusted ingress peer', '203.0.113.7', '192.0.2.7'],
  ] as const) {
    test(`${kind} maps ${label} to a generic server error without fetching`, async () => {
      // Given: a production trusted-header request that cannot establish one canonical IP.
      const calls: FetchCall[] = []
      const headers = { ...FORGED_HEADERS, 'cf-connecting-ip': clientHeader }
      const handler = evaluateRoute(
        kind,
        trustedConfig(),
        calls,
        makeResponse(200, CALLBACK_PAYLOAD),
        [],
        [],
      )

      // When/Then: the manual route rejects before fetch with the generic BFF taxonomy.
      await assert.rejects(
        () => handler(makeEvent(peer, headers, { code: 'code', state: 'state' })),
        (error: unknown) => error instanceof FakeBffError
          && error.statusCode === 500
          && error.statusMessage === 'SERVER_ERROR'
          && !JSON.stringify(error).includes('not-an-ip')
          && !JSON.stringify(error).includes('203.0.113.7'),
      )

      assert.equal(calls.length, 0)
    })
  }
}

for (const kind of ['initiation', 'callback'] as const) {
  test(`${kind} preserves HTTP 429 ownership and BFF RATE_LIMITED mapping`, async () => {
    // Given: AuthServer returns the existing upstream rate-limit status.
    const calls: FetchCall[] = []
    const handler = evaluateRoute(
      kind,
      trustedConfig(),
      calls,
      makeResponse(429, { error: 'rate limited' }),
      [],
      [],
      '/home',
    )

    // When/Then: the route rethrows the typed BFF 429 instead of redirecting or remapping it.
    await assert.rejects(
      () => handler(makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'code', state: 'state' })),
      (error: unknown) => error !== null && typeof error === 'object'
        && 'statusCode' in error && error.statusCode === 429
        && 'statusMessage' in error && error.statusMessage === 'RATE_LIMITED',
    )
    assert.equal(calls.length, 1)
  })
}
