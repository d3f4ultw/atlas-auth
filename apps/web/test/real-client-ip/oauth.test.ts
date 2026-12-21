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
import { resolveRequestedPostAuthRoute, resolveReturnPath } from '../../utils/post-auth-route'
import { normalizeAuthUser } from '../../utils/auth-identity'
import { extractFunctionBody, readWebSource, transpileTs } from '../logout-session-sync/helpers'

type HeaderValue = string | readonly string[] | undefined
type FakeEvent = ClientIpRequestEvent & {
  readonly query: Readonly<Record<string, unknown>>
  readonly oauthBrowserProof?: string
  readonly oauthReturnPath?: string
  readonly existingAuthJsSession?: string
}
type FetchCall = { readonly url: string; readonly init: RequestInit }
type Redirect = { readonly location: string; readonly status: number }
type RouteHandler = (event: FakeEvent) => Promise<unknown>
type RouteKind = 'initiation' | 'callback'
type OAuthCookieSpy = {
  readonly generatedProofs: string[]
  readonly setProofs: string[]
  readonly challengeTokens?: string[]
  clearCount: number
  returnPaths?: Array<string | null>
  returnClearCount?: number
}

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

const CALLBACK_CHALLENGE_PAYLOAD = {
  user: { id: 'user-1', email: 'user@example.com', name: 'User' },
  challenge_token: 'challenge-token',
  challenge_type: 'totp',
}

function makeEvent(
  peer: string | undefined,
  headers: Readonly<Record<string, HeaderValue>> = FORGED_HEADERS,
  query: Readonly<Record<string, unknown>> = {},
  browserProof: string | null = 'browser-proof',
): FakeEvent {
  return {
    node: { req: { headers, socket: { remoteAddress: peer } } },
    query,
    existingAuthJsSession: 'existing-authjs-session',
    ...(browserProof === null ? {} : { oauthBrowserProof: browserProof }),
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
  cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 },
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
    OAUTH_BROWSER_PROOF_HEADER: 'X-Auth-OAuth-Browser-Proof',
    generateOAuthBrowserProof: () => {
      const proof = `generated-proof-${cookieSpy.generatedProofs.length + 1}`
      cookieSpy.generatedProofs.push(proof)
      return proof
    },
    setOAuthBrowserProofCookie: (_event: FakeEvent, proof: string) => {
      cookieSpy.setProofs.push(proof)
    },
    getOAuthBrowserProofCookie: (event: FakeEvent) => event.oauthBrowserProof,
    clearOAuthBrowserProofCookie: () => {
      cookieSpy.clearCount += 1
    },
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
    fetchAuthServer: async (url: string, init: RequestInit): Promise<object> => {
      calls.push({ url, init })
      return response
    },
    getQuery: (event: FakeEvent) => event.query,
    getRequestHeader: (event: FakeEvent, name: string) => {
      const value = event.node.req.headers[name.toLowerCase()]
      return typeof value === 'string' ? value : undefined
    },
    isOAuthCallbackResponse,
    resolveRequestedPostAuthRoute,
    setOAuthReturnPath: (_event: FakeEvent, hint: unknown) => {
      cookieSpy.returnPaths?.push(resolveReturnPath(hint))
    },
    getOAuthReturnPath: (event: FakeEvent) => resolveReturnPath(event.oauthReturnPath),
    clearOAuthReturnPath: () => {
      cookieSpy.returnClearCount = (cookieSpy.returnClearCount ?? 0) + 1
    },
    useRuntimeConfig: () => ({ public: { postAuthRoute } }),
    emitTiming: () => undefined,
    genCorrelationId: () => 'correlation-test',
    finalizeBffSession: async (_event: FakeEvent, _user: unknown, _tokens: unknown, options: { correlationId?: string }) => {
      const correlationId = options.correlationId
      if (!correlationId) throw new Error('missing OAuth correlation ID')
      sessionCorrelationIds.push(correlationId)
    },
    setChallengeCookie: (_event: FakeEvent, token: string) => {
      cookieSpy.challengeTokens?.push(token)
    },
    normalizeAuthUser,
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
  const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
  const handler = evaluateRoute(
    'initiation',
    trustedConfig(),
    calls,
    makeResponse(302, undefined, 'https://accounts.google.test/consent'),
    redirects,
    [],
    undefined,
    cookieSpy,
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
  assert.equal(headers.get('x-auth-oauth-browser-proof'), cookieSpy.setProofs[0])
  assert.equal(cookieSpy.generatedProofs.length, 1)
  assert.deepEqual(cookieSpy.setProofs, [cookieSpy.generatedProofs[0]])
  assert.equal(result.location.includes(cookieSpy.generatedProofs[0] ?? ''), false)
  assert.equal(call.init.redirect, 'manual')
})

test('OAuth initiation does not commit a browser proof when AuthServer does not return a provider redirect', async () => {
  const calls: FetchCall[] = []
  const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
  const handler = evaluateRoute(
    'initiation',
    trustedConfig(),
    calls,
    makeResponse(503, { error: 'unavailable' }),
    [],
    [],
    undefined,
    cookieSpy,
  )

  assert.deepEqual(
    await handler(makeEvent('198.51.100.7')),
    { location: '/login?error=oauth', status: 302 },
  )
  assert.equal(cookieSpy.generatedProofs.length, 1)
  assert.deepEqual(cookieSpy.setProofs, [])
})

test('OAuth callback forwards canonical IP, correlation ID, User-Agent, query, and response semantics', async () => {
  // Given: a trusted ingress peer, forged headers, and the normal callback query.
  const calls: FetchCall[] = []
  const redirects: Redirect[] = []
  const sessionCorrelationIds: string[] = []
  const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
  const handler = evaluateRoute(
    'callback',
    trustedConfig(),
    calls,
    makeResponse(200, CALLBACK_PAYLOAD),
    redirects,
    sessionCorrelationIds,
    undefined,
    cookieSpy,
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
  assert.equal(cookieSpy.clearCount, 1)
})

test('OAuth callback binds AuthServer forwarding and finalization to the same browser proof', async () => {
  const initiationCalls: FetchCall[] = []
  const initiationCookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
  const initiationHandler = evaluateRoute(
    'initiation',
    trustedConfig(),
    initiationCalls,
    makeResponse(302, undefined, 'https://accounts.google.test/consent'),
    [],
    [],
    undefined,
    initiationCookieSpy,
  )
  await initiationHandler(makeEvent('198.51.100.7'))

  const browserProof = initiationCookieSpy.setProofs[0]
  assert.ok(browserProof)

  const callbackCalls: FetchCall[] = []
  const sessionCorrelationIds: string[] = []
  const callbackCookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
  const callbackHandler = evaluateRoute(
    'callback',
    trustedConfig(),
    callbackCalls,
    makeResponse(200, CALLBACK_PAYLOAD),
    [],
    sessionCorrelationIds,
    '/home',
    callbackCookieSpy,
  )

  const result = await callbackHandler(
    makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'code', state: 'state' }, browserProof),
  )

  assert.deepEqual(result, { location: '/home', status: 302 })
  assert.equal(new Headers(firstCall(callbackCalls).init.headers).get('x-auth-oauth-browser-proof'), browserProof)
  assert.deepEqual(sessionCorrelationIds, ['correlation-test'])
  assert.equal(callbackCookieSpy.clearCount, 1)
})

test('OAuth callback preserves the existing 2FA challenge path without Auth.js finalization', async () => {
  const calls: FetchCall[] = []
  const redirects: Redirect[] = []
  const sessionCorrelationIds: string[] = []
  const cookieSpy: OAuthCookieSpy = {
    generatedProofs: [],
    setProofs: [],
    challengeTokens: [],
    clearCount: 0,
  }
  const handler = evaluateRoute(
    'callback',
    trustedConfig(),
    calls,
    makeResponse(200, CALLBACK_CHALLENGE_PAYLOAD),
    redirects,
    sessionCorrelationIds,
    undefined,
    cookieSpy,
  )

  const result = await handler(
    makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'code', state: 'state' }),
  )

  assert.deepEqual(result, { location: '/2fa/challenge', status: 302 })
  assert.deepEqual(cookieSpy.challengeTokens, ['challenge-token'])
  assert.deepEqual(sessionCorrelationIds, [])
  assert.equal(cookieSpy.clearCount, 1)
  assert.equal(calls.length, 1)
})

test('OAuth provider cancellation forwards the proof, consumes no Auth.js session, and clears only the proof slot', async () => {
  const calls: FetchCall[] = []
  const sessionCorrelationIds: string[] = []
  const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
  const handler = evaluateRoute(
    'callback',
    trustedConfig(),
    calls,
    makeResponse(400, { error: 'oauth authorization denied' }),
    [],
    sessionCorrelationIds,
    '/home',
    cookieSpy,
  )
  const event = makeEvent(
    '198.51.100.7',
    FORGED_HEADERS,
    { error: 'access_denied', state: 'cancel-state' },
  )

  const result = await handler(event)

  assert.deepEqual(result, { location: '/login?error=oauth', status: 302 })
  assert.equal(
    firstCall(calls).url,
    'http://auth.test/auth/oauth/google/callback?error=access_denied&state=cancel-state',
  )
  assert.equal(new Headers(firstCall(calls).init.headers).get('x-auth-oauth-browser-proof'), 'browser-proof')
  assert.deepEqual(sessionCorrelationIds, [])
  assert.equal(cookieSpy.clearCount, 1)
  assert.equal(event.existingAuthJsSession, 'existing-authjs-session')
})

test('OAuth callback rejects missing or different browser proofs before AuthServer and finalization', async () => {
  for (const [label, proof] of [['missing', null], ['different', 'different-browser-proof']] as const) {
    const calls: FetchCall[] = []
    const sessionCorrelationIds: string[] = []
    const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
    const handler = evaluateRoute(
      'callback',
      trustedConfig(),
      calls,
      proof === null
        ? makeResponse(200, CALLBACK_PAYLOAD)
        : makeResponse(400, { error: 'state mismatch' }),
      [],
      sessionCorrelationIds,
      '/home',
      cookieSpy,
    )

    const event = makeEvent(
      '198.51.100.7',
      FORGED_HEADERS,
      { code: 'code', state: 'state' },
      proof,
    )
    const result = await handler(event)

    assert.deepEqual(result, { location: '/login?error=oauth', status: 302 }, label)
    assert.equal(calls.length, proof === null ? 0 : 1, label)
    assert.deepEqual(sessionCorrelationIds, [], label)
    assert.equal(cookieSpy.clearCount, 1, label)
    assert.equal(event.existingAuthJsSession, 'existing-authjs-session', label)
  }
})

test('a second successful OAuth initiation replaces the single browser proof slot', async () => {
  const calls: FetchCall[] = []
  const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
  const handler = evaluateRoute(
    'initiation',
    trustedConfig(),
    calls,
    makeResponse(302, undefined, 'https://accounts.google.test/consent'),
    [],
    [],
    undefined,
    cookieSpy,
  )

  await handler(makeEvent('198.51.100.7'))
  await handler(makeEvent('198.51.100.7'))

  assert.equal(cookieSpy.generatedProofs.length, 2)
  assert.notEqual(cookieSpy.generatedProofs[0], cookieSpy.generatedProofs[1])
  assert.deepEqual(cookieSpy.setProofs, cookieSpy.generatedProofs)

  const firstAttemptCallbackCalls: FetchCall[] = []
  const firstAttemptHandler = evaluateRoute(
    'callback',
    trustedConfig(),
    firstAttemptCallbackCalls,
    makeResponse(400, { error: 'state mismatch' }),
    [],
    [],
    '/home',
  )
  assert.deepEqual(
    await firstAttemptHandler(
      makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'first-code', state: 'first-state' }, cookieSpy.setProofs[1]),
    ),
    { location: '/login?error=oauth', status: 302 },
  )
  assert.equal(firstAttemptCallbackCalls.length, 1)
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

test('OAuth initiation retains a safe path only in the local cookie lifecycle', async () => {
  const calls: FetchCall[] = []
  const redirects: Redirect[] = []
  const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0, returnPaths: [] }
  const url = 'https://issuer.example/authorize'
  const handler = evaluateRoute('initiation', trustedConfig(), calls, makeResponse(302, {}, url), redirects, [], undefined, cookieSpy)

  for (const hint of ['/profile/sessions', '//external.example', undefined]) {
    await handler(makeEvent('198.51.100.7', FORGED_HEADERS, { returnTo: hint }))
  }
  assert.deepEqual(cookieSpy.returnPaths, ['/profile/sessions', null, null])
  assert.ok(calls.every(call => !call.url.includes('returnTo')))
  assert.ok(redirects.every(redirect => redirect.location === url))
})

test('OAuth callback resumes success or 2FA and clears the local hint on terminal responses', async () => {
  const event = makeEvent('198.51.100.7', FORGED_HEADERS, { code: 'code', state: 'state' })
  for (const [status, payload, expected] of [
    [200, CALLBACK_PAYLOAD, '/profile/sessions'],
    [200, CALLBACK_CHALLENGE_PAYLOAD, '/2fa/challenge?returnTo=%2Fprofile%2Fsessions'],
    [400, {}, '/login?error=oauth'],
  ] as const) {
    const redirects: Redirect[] = []
    const cookieSpy: OAuthCookieSpy = { generatedProofs: [], setProofs: [], clearCount: 0 }
    const handler = evaluateRoute('callback', trustedConfig(), [], makeResponse(status, payload), redirects, [], '/home', cookieSpy)
    await handler({ ...event, oauthReturnPath: '/profile/sessions' })
    assert.equal(redirects[0]?.location, expected)
    assert.equal(cookieSpy.returnClearCount, 1)
  }

  const redirects: Redirect[] = []
  const handler = evaluateRoute('callback', trustedConfig(), [], makeResponse(200, CALLBACK_PAYLOAD), redirects, [], '/home')
  await handler({ ...event, oauthReturnPath: '//external.example' })
  assert.equal(redirects[0]?.location, '/home')
})
