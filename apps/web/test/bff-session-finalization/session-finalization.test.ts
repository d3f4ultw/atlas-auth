import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractFunctionBody, readWebSource, transpileTs } from '../logout-session-sync/helpers'

type FakeError = Error & { statusCode?: number; statusMessage?: string }

function fakeError(statusCode: number, statusMessage: string): FakeError {
  const error = new Error(statusMessage) as FakeError
  error.statusCode = statusCode
  error.statusMessage = statusMessage
  return error
}

function evaluateFactory<T>(source: string, snippets: readonly string[], scope: Record<string, unknown>): T {
  const program = transpileTs(snippets.join('\n'))
  const keys = Object.keys(scope)
  const values = keys.map(key => scope[key])
  const factory = new Function(...keys, `${program}\nreturn (${source});`) as (...args: unknown[]) => unknown
  return factory(...values) as T
}

function buildSessionCookieMatcher(): (cookies: readonly string[]) => boolean {
  const source = readWebSource('server/utils/authserver.ts')
  const snippets = [
    extractFunctionBody(source, 'function authJsSessionCookieBase'),
    extractFunctionBody(source, 'function parseSetCookie'),
    extractFunctionBody(source, 'function hasUsableAuthJsSessionCookie'),
  ]
  return evaluateFactory<(cookies: readonly string[]) => boolean>(
    'hasUsableAuthJsSessionCookie',
    snippets,
    { process },
  )
}

interface ResponseEvent {
  readonly node: { readonly res: { headers?: string | string[] } }
}

function buildCreateBffSessionHarness(
  callbackCookies: string[],
  options: { readonly csrfToken?: string; readonly callbackError?: Error } = {},
): {
  readonly run: () => Promise<void>
  readonly event: ResponseEvent
  readonly setHeaders: Array<string | string[]>
} {
  const source = readWebSource('server/utils/authserver.ts')
  const snippets = [
    extractFunctionBody(source, 'function extractSetCookies'),
    extractFunctionBody(source, 'function authJsSessionCookieBase'),
    extractFunctionBody(source, 'function parseSetCookie'),
    extractFunctionBody(source, 'function hasUsableAuthJsSessionCookie'),
    extractFunctionBody(source, 'async function createBffSession'),
  ]
  const event: ResponseEvent = { node: { res: {} } }
  const setHeaders: Array<string | string[]> = []
  const responses = [
    {
      _data: options.csrfToken === undefined ? { csrfToken: 'csrf-token' } : { csrfToken: options.csrfToken },
      headers: { getSetCookie: () => ['next-auth.csrf-token=csrf-cookie; Path=/'] },
    },
    {
      _data: {},
      headers: { getSetCookie: () => callbackCookies },
    },
  ]
  let responseIndex = 0
  const $fetch = {
    raw: async () => {
      if (responseIndex === 1 && options.callbackError) throw options.callbackError
      const response = responses[responseIndex]
      responseIndex += 1
      if (!response) throw new Error('unexpected internal fetch')
      return response
    },
  }
  const createBffSession = evaluateFactory<(event: ResponseEvent, user: unknown, tokens: unknown) => Promise<void>>(
    'createBffSession',
    snippets,
    {
      process,
      $fetch,
      createError: ({ statusCode, statusMessage }: { statusCode: number; statusMessage: string }) =>
        fakeError(statusCode, statusMessage),
      emitTiming: () => undefined,
      getRequiredServerSecret: () => 'server-secret',
      getResponseHeader: (target: ResponseEvent) => target.node.res.headers,
      setResponseHeader: (target: ResponseEvent, _name: string, value: string | string[]) => {
        target.node.res.headers = value
        setHeaders.push(value)
      },
      splitCookiesString: (value: string | string[]) => Array.isArray(value) ? value.flat() : [value],
    },
  )

  return {
    event,
    setHeaders,
    run: () => createBffSession(event, { id: 'user', email: 'user@example.com' }, {
      accessToken: 'access-token',
      refreshToken: 'refresh-token',
    }),
  }
}

interface FinalizerHarness {
  readonly run: (options?: Partial<{
    readonly compensation: 'fresh-session' | 'none'
    readonly clearChallengeOnSuccess: boolean
  }>) => Promise<void>
  readonly events: string[]
  readonly logoutCalls: Array<{ refreshToken: string; operation?: string }>
}

function buildFinalizerHarness(createErrorOnSession: FakeError | undefined, compensationFails = false): FinalizerHarness {
  const source = readWebSource('server/utils/bff-session-finalization.ts')
  const snippets = [
    extractFunctionBody(source, 'function isNetworkFailure'),
    extractFunctionBody(source, 'function finalizationError'),
    extractFunctionBody(source, 'async function bestEffortRevokeFreshSession'),
    extractFunctionBody(source, 'async function finalizeBffSession'),
  ]
  const events: string[] = []
  const logoutCalls: Array<{ refreshToken: string; operation?: string }> = []
  const finalizer = evaluateFactory<(
    event: unknown,
    user: unknown,
    tokens: { refreshToken: string },
    options: {
      operation: string
      compensation: 'fresh-session' | 'none'
      clearChallengeOnSuccess?: boolean
    },
  ) => Promise<void>>('finalizeBffSession', snippets, {
    createError: ({ statusCode, statusMessage }: { statusCode: number; statusMessage: string }) =>
      fakeError(statusCode, statusMessage),
    BffErrorCode: { NETWORK_ERROR: 'NETWORK_ERROR', SERVER_ERROR: 'SERVER_ERROR' },
    createBffSession: async () => {
      events.push('create')
      if (createErrorOnSession) throw createErrorOnSession
    },
    clearChallengeCookie: () => events.push('clear-challenge'),
    callAuthServer: async (_event: unknown, _path: string, options: { body?: { refresh_token?: string } }) => {
      logoutCalls.push({ refreshToken: options.body?.refresh_token ?? '' })
      if (compensationFails) throw new Error('compensation failed')
    },
    console: { error: () => undefined, info: () => undefined },
    AbortSignal: { timeout: () => ({}) },
  })

  return {
    events,
    logoutCalls,
    run: (options = {}) => finalizer(
      {},
      { id: 'user', email: 'user@example.com' },
      { refreshToken: 'server-only-refresh-token' },
      {
        operation: 'email-verification',
        compensation: options.compensation ?? 'fresh-session',
        clearChallengeOnSuccess: options.clearChallengeOnSuccess ?? true,
      },
    ),
  }
}

test('Auth.js session-cookie matcher accepts unchunked and contiguous chunked sessions', () => {
  const previousOrigin = process.env.AUTH_ORIGIN
  process.env.AUTH_ORIGIN = 'https://app.example.test/api/auth'
  try {
    const hasSession = buildSessionCookieMatcher()
    assert.equal(hasSession(['__Secure-next-auth.session-token=token; Path=/']), true)
    assert.equal(hasSession([
      '__Secure-next-auth.session-token.0=chunk-a; Path=/',
      '__Secure-next-auth.session-token.1=chunk-b; Path=/',
    ]), true)
  } finally {
    if (previousOrigin === undefined) delete process.env.AUTH_ORIGIN
    else process.env.AUTH_ORIGIN = previousOrigin
  }
})

test('Auth.js session-cookie matcher fails closed for missing, empty, deleted, and incomplete cookies', () => {
  const previousOrigin = process.env.AUTH_ORIGIN
  process.env.AUTH_ORIGIN = 'http://localhost:3001/api/auth'
  try {
    const hasSession = buildSessionCookieMatcher()
    for (const malformedCookie of ['', 'malformed', '=value', 'name=']) {
      assert.equal(hasSession([malformedCookie]), false, `malformed cookie accepted: ${JSON.stringify(malformedCookie)}`)
    }
    assert.equal(hasSession(['next-auth.csrf-token=csrf; Path=/']), false)
    assert.equal(hasSession(['next-auth.session-token=; Max-Age=0; Path=/']), false)
    assert.equal(hasSession(['next-auth.session-token.1=chunk-b; Path=/']), false)
    assert.equal(hasSession([
      'next-auth.session-token.0=chunk-a; Path=/',
      'next-auth.session-token.2=chunk-c; Path=/',
    ]), false)
  } finally {
    if (previousOrigin === undefined) delete process.env.AUTH_ORIGIN
    else process.env.AUTH_ORIGIN = previousOrigin
  }
})

test('createBffSession stages validation and preserves existing and callback cookies', async () => {
  const harness = buildCreateBffSessionHarness([
    'next-auth.session-token.0=chunk-a; Path=/; HttpOnly',
    'next-auth.session-token.1=chunk-b; Path=/; HttpOnly',
    'next-auth.csrf-token=csrf; Path=/',
  ])
  harness.event.node.res.headers = ['unrelated=value; Path=/']

  await harness.run()

  assert.deepEqual(harness.setHeaders, [[
    'unrelated=value; Path=/',
    'next-auth.session-token.0=chunk-a; Path=/; HttpOnly',
    'next-auth.session-token.1=chunk-b; Path=/; HttpOnly',
    'next-auth.csrf-token=csrf; Path=/',
  ]])
})

test('createBffSession rejects a 2xx callback without a session cookie before outer mutation', async () => {
  const harness = buildCreateBffSessionHarness(['next-auth.csrf-token=csrf; Path=/'])

  await assert.rejects(harness.run(), (error: unknown) =>
    error !== null && typeof error === 'object'
      && 'statusCode' in error && error.statusCode === 500
      && 'statusMessage' in error && error.statusMessage === 'Auth.js session cookie missing')
  assert.deepEqual(harness.setHeaders, [])
})

test('createBffSession fails closed when Auth.js CSRF finalization does not return a token', async () => {
  const harness = buildCreateBffSessionHarness([], { csrfToken: '' })

  await assert.rejects(harness.run(), (error: unknown) =>
    error !== null && typeof error === 'object'
      && 'statusCode' in error && error.statusCode === 500
      && 'statusMessage' in error && error.statusMessage === 'Missing CSRF token')
  assert.deepEqual(harness.setHeaders, [])
})

test('createBffSession does not mutate the outer response when the callback fails', async () => {
  const harness = buildCreateBffSessionHarness([], { callbackError: new Error('callback failed') })

  await assert.rejects(harness.run())
  assert.deepEqual(harness.setHeaders, [])
})

test('successful finalization clears a challenge only after Auth.js session creation succeeds', async () => {
  const harness = buildFinalizerHarness(undefined)

  await harness.run()

  assert.deepEqual(harness.events, ['create', 'clear-challenge'])
  assert.deepEqual(harness.logoutCalls, [])
})

test('fresh-session finalization compensates and clears a consumed challenge on Auth.js failure', async () => {
  const harness = buildFinalizerHarness(fakeError(500, 'Auth.js session cookie missing'))

  await assert.rejects(harness.run(), (error: unknown) =>
    error !== null && typeof error === 'object'
      && 'statusCode' in error && error.statusCode === 500
      && 'statusMessage' in error && error.statusMessage === 'SERVER_ERROR')
  assert.deepEqual(harness.events, ['create', 'clear-challenge'])
  assert.deepEqual(harness.logoutCalls, [{ refreshToken: 'server-only-refresh-token' }])
})

test('compensation failure remains a sanitized authentication failure', async () => {
  const harness = buildFinalizerHarness(fakeError(503, 'callback failed'), true)

  await assert.rejects(harness.run(), (error: unknown) =>
    error !== null && typeof error === 'object'
      && 'statusCode' in error && error.statusCode === 503
      && 'statusMessage' in error && error.statusMessage === 'NETWORK_ERROR')
  assert.deepEqual(harness.events, ['create', 'clear-challenge'])
  assert.equal(harness.logoutCalls.length, 1)
})

test('refresh finalization never invokes fresh-session compensation', async () => {
  const harness = buildFinalizerHarness(fakeError(500, 'missing session cookie'))

  await assert.rejects(harness.run({ compensation: 'none', clearChallengeOnSuccess: false }))
  assert.deepEqual(harness.events, ['create'])
  assert.deepEqual(harness.logoutCalls, [])
})

test('all fresh-session completion routes adopt the shared finalizer and refresh opts out of compensation', () => {
  const expectations: ReadonlyArray<readonly [string, string]> = [
    ['server/api/bff/auth/login.post.ts', "operation: 'login'"],
    ['server/api/bff/auth/email-verification/challenge-verify.post.ts', "operation: 'email-verification'"],
    ['server/api/bff/auth/2fa/challenge.post.ts', "operation: '2fa'"],
    ['server/api/bff/auth/oauth/google/callback.get.ts', "operation: 'oauth'"],
    ['server/api/bff/auth/refresh.post.ts', "operation: 'refresh'"],
    ['server/utils/withTokenRefresh.ts', "operation: 'refresh'"],
  ]

  for (const [file, operation] of expectations) {
    const source = readWebSource(file)
    const finalizationSource = file === 'server/api/bff/auth/refresh.post.ts'
      ? `${source}\n${readWebSource('server/utils/withTokenRefresh.ts')}`
      : source
    assert.ok(
      /finalizeBffSession\(/.test(source) || /refreshSessionAndFinalize\(/.test(source),
      file,
    )
    assert.match(finalizationSource, new RegExp(operation.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), file)
  }

  assert.match(readWebSource('server/api/bff/auth/login.post.ts'), /compensation: 'fresh-session'/)
  assert.match(readWebSource('server/api/bff/auth/email-verification/challenge-verify.post.ts'), /clearChallengeOnSuccess: true/)
  assert.match(readWebSource('server/api/bff/auth/2fa/challenge.post.ts'), /clearChallengeOnSuccess: true/)
  assert.match(readWebSource('server/utils/withTokenRefresh.ts'), /compensation: 'none'/)
})
