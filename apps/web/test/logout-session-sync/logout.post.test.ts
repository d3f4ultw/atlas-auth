/**
 * Regression tests for the `POST /api/bff/auth/logout` handler.
 *
 * The real handler source is evaluated with its collaborators stubbed
 * (see helpers.ts for the sanctioned seam), so origin gating, session
 * idempotence, and cleanup ordering are asserted against the actual
 * production control flow — not a copy of it.
 *
 * The origin/idempotence/AuthServer-failure assertions are invariants
 * that must keep passing; the final test is RED against the current
 * `clearBffSession` because production (`__Secure-`/`__Host-`) cookie
 * names are not yet expired.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  HTTPS_AUTH_ORIGIN,
  buildLogoutHandler,
  cookieHeaderFor,
  createClearBffSessionHarness,
  expectedNextAuthCookies,
  extractAuthErrorCodes,
  extractBffErrorCodes,
  makeFakeEvent,
  type AuthSessionLike,
} from './helpers'

const SESSION: AuthSessionLike = {
  id: 'user-1',
  email: 'user@example.com',
  accessToken: 'access-token',
  refreshToken: 'refresh-token',
}

function createForbiddenError(): Error & { statusCode: number, statusMessage: string } {
  return Object.assign(new Error('forbidden'), {
    statusCode: 403,
    statusMessage: extractBffErrorCodes().FORBIDDEN ?? 'FORBIDDEN',
  })
}

test('logout does not clear cookies when requireOrigin rejects the request origin', async () => {
  // Given: a request whose origin fails the CSRF gate.
  let clearCalls = 0
  const handler = buildLogoutHandler({
    requireOrigin: () => {
      throw createForbiddenError()
    },
    requireSession: () => Promise.resolve(SESSION),
    callAuthServer: () => Promise.resolve(undefined),
    clearBffSession: () => {
      clearCalls++
    },
  })

  // When/Then: the handler rejects with the 403 and no cleanup happens.
  await assert.rejects(handler(makeFakeEvent()), (err: unknown) => {
    assert.ok(typeof err === 'object' && err !== null && 'statusCode' in err)
    assert.equal(err.statusCode, 403)
    return true
  })
  assert.equal(clearCalls, 0, 'cookie cleanup must not run after a 403 origin rejection')
})

test('logout without a session cookie is idempotent: clears cookies, skips AuthServer, returns ok', async () => {
  // Given: a request whose Auth.js session can no longer be decoded.
  let clearCalls = 0
  let authServerCalls = 0
  const handler = buildLogoutHandler({
    requireOrigin: () => {},
    requireSession: () => Promise.reject(Object.assign(new Error('unauthorized'), { statusCode: 401 })),
    callAuthServer: () => {
      authServerCalls++
      return Promise.resolve(undefined)
    },
    clearBffSession: () => {
      clearCalls++
    },
  })

  // When: the handler runs.
  const result = await handler(makeFakeEvent())

  // Then: local cleanup still happens once, AuthServer is never called, and the route stays 200-shaped.
  assert.deepEqual(result, { status: 'ok' })
  assert.equal(clearCalls, 1)
  assert.equal(authServerCalls, 0, 'AuthServer revoke must be skipped when there is no session')
})

test('logout clears cookies and returns ok even when the AuthServer revoke call fails', async () => {
  // Given: a valid session but an unreachable/failing AuthServer (non-BFF error).
  let clearCalls = 0
  const handler = buildLogoutHandler({
    requireOrigin: () => {},
    requireSession: () => Promise.resolve(SESSION),
    callAuthServer: () => Promise.reject(new Error('socket hang up')),
    clearBffSession: () => {
      clearCalls++
    },
  })

  // When: the handler runs.
  const result = await handler(makeFakeEvent())

  // Then: the failure is logged-and-proceed — local cleanup happens and the route returns ok.
  assert.deepEqual(result, { status: 'ok' })
  assert.equal(clearCalls, 1)
})

test('logout maps AuthServer SERVER_ERROR to UPSTREAM_AUTH_ERROR and still clears local cookies', async () => {
  // Given: the typed AuthServer failure produced by callAuthServer for an
  // internal upstream/database error.
  const authServerError = extractAuthErrorCodes().SERVER_ERROR ?? 'AUTH_SERVER_ERROR'
  const upstreamCode = extractBffErrorCodes().UPSTREAM_AUTH_ERROR ?? 'UPSTREAM_AUTH_ERROR'
  let clearCalls = 0
  const handler = buildLogoutHandler({
    requireOrigin: () => {},
    requireSession: () => Promise.resolve(SESSION),
    callAuthServer: () => Promise.reject(Object.assign(new Error('database detail must stay server-side'), {
      statusMessage: authServerError,
      authMessage: 'internal database detail',
    })),
    clearBffSession: () => {
      clearCalls++
    },
  })

  // When/Then: the typed upstream error is mapped, cleanup is preserved, and
  // the browser-facing error contains neither internal message.
  await assert.rejects(handler(makeFakeEvent()), (err: unknown) => {
    assert.ok(typeof err === 'object' && err !== null)
    const h3Error = err as { statusCode?: unknown, statusMessage?: unknown }
    assert.equal(h3Error.statusCode, 503)
    assert.equal(h3Error.statusMessage, upstreamCode)
    assert.equal(JSON.stringify(err).includes('database'), false)
    return true
  })
  assert.equal(clearCalls, 1)
})

test('logout preserves a genuine BFF SERVER_ERROR and skips cleanup', async () => {
  // Given: an error already created by the BFF itself, not by AuthServer.
  const bffServerError = extractBffErrorCodes().SERVER_ERROR ?? 'SERVER_ERROR'
  let clearCalls = 0
  const handler = buildLogoutHandler({
    requireOrigin: () => {},
    requireSession: () => Promise.resolve(SESSION),
    callAuthServer: () => Promise.reject(Object.assign(new Error('BFF failure'), {
      statusMessage: bffServerError,
      statusCode: 500,
    })),
    clearBffSession: () => {
      clearCalls++
    },
  })

  // When/Then: the BFF-owned failure remains untouched.
  await assert.rejects(handler(makeFakeEvent()), (err: unknown) => {
    assert.ok(typeof err === 'object' && err !== null)
    const h3Error = err as { statusCode?: unknown, statusMessage?: unknown }
    assert.equal(h3Error.statusCode, 500)
    assert.equal(h3Error.statusMessage, bffServerError)
    return true
  })
  assert.equal(clearCalls, 0)
})

test('logout rethrows pre-mapped BFF errors without clearing cookies', async () => {
  // Given: the AuthServer call fails with an already-mapped BFF error code.
  const rateLimited = extractBffErrorCodes().RATE_LIMITED ?? 'RATE_LIMITED'
  let clearCalls = 0
  const handler = buildLogoutHandler({
    requireOrigin: () => {},
    requireSession: () => Promise.resolve(SESSION),
    callAuthServer: () =>
      Promise.reject(Object.assign(new Error('rate limited'), { statusMessage: rateLimited })),
    clearBffSession: () => {
      clearCalls++
    },
  })

  // When/Then: the mapped error propagates and cleanup is skipped.
  await assert.rejects(handler(makeFakeEvent()), (err: unknown) => {
    assert.ok(typeof err === 'object' && err !== null && 'statusMessage' in err)
    assert.equal(err.statusMessage, rateLimited)
    return true
  })
  assert.equal(clearCalls, 0, 'pre-mapped BFF errors must abort before cookie cleanup')
})

test('idempotent logout expires the production (__Secure-/__Host-) cookie names', async () => {
  // Given: an HTTPS origin, production cookies on the request, and no decodable session.
  const expected = expectedNextAuthCookies(HTTPS_AUTH_ORIGIN)
  const cookieHarness = createClearBffSessionHarness(cookieHeaderFor(expected.names))
  const handler = buildLogoutHandler({
    requireOrigin: () => {},
    requireSession: () => Promise.reject(Object.assign(new Error('unauthorized'), { statusCode: 401 })),
    callAuthServer: () => Promise.reject(new Error('AuthServer must not be called')),
    clearBffSession: () => cookieHarness.run(),
  })

  // When: the handler runs against the real clearBffSession under the production origin.
  const previous = process.env.AUTH_ORIGIN
  process.env.AUTH_ORIGIN = HTTPS_AUTH_ORIGIN
  try {
    assert.deepEqual(await handler(cookieHarness.event), { status: 'ok' })
  } finally {
    if (previous === undefined) delete process.env.AUTH_ORIGIN
    else process.env.AUTH_ORIGIN = previous
  }

  // Then: every production cookie name — including __Host-next-auth.csrf-token — is expired.
  for (const name of expected.names) {
    assert.ok(
      cookieHarness.deletes.some(deletion => deletion.name === name),
      `idempotent logout must expire production cookie ${name}`,
    )
  }
})
