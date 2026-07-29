/**
 * Red regression tests for `clearBffSession` cookie coverage.
 *
 * The current implementation hard-codes six unprefixed `next-auth.*` names
 * with `secure: true` (server/utils/authserver.ts:234-253). Under an HTTPS
 * `AUTH_ORIGIN`, NextAuth v4 issues `__Secure-`/`__Host-` prefixed cookies
 * and may chunk the session token into `.N` suffixes, so the production
 * session cookie survives logout. These tests encode the approved
 * cookie-name matrix (plan §5) and MUST fail against the current source
 * until the production fix lands.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  HTTP_AUTH_ORIGIN,
  HTTPS_AUTH_ORIGIN,
  cookieHeaderFor,
  createClearBffSessionHarness,
  emittedNames,
  expectedNextAuthCookies,
} from './helpers'

function withAuthOrigin(origin: string, run: () => void): void {
  const previous = process.env.AUTH_ORIGIN
  process.env.AUTH_ORIGIN = origin
  try {
    run()
  } finally {
    if (previous === undefined) delete process.env.AUTH_ORIGIN
    else process.env.AUTH_ORIGIN = previous
  }
}

test('clearBffSession derives unprefixed next-auth.* names with secure:false for an HTTP AUTH_ORIGIN', () => {
  // Given: an HTTP origin and a request carrying the six unprefixed NextAuth v4 cookies.
  const expected = expectedNextAuthCookies(HTTP_AUTH_ORIGIN)
  const harness = createClearBffSessionHarness(cookieHeaderFor(expected.names))

  // When: the production clearBffSession runs.
  withAuthOrigin(HTTP_AUTH_ORIGIN, harness.run)

  // Then: exactly the unprefixed matrix is expired, with secure flipped off for http.
  assert.equal(expected.useSecureCookies, false)
  assert.deepEqual(emittedNames(harness), [...expected.names].sort())
  for (const deletion of harness.deletes) {
    assert.equal(deletion.options.secure, false, `${deletion.name} must not use Secure on an http origin`)
  }
})

test('clearBffSession derives __Secure-/__Host- prefixed names for an HTTPS AUTH_ORIGIN', () => {
  // Given: an HTTPS origin and a request carrying the production NextAuth v4 cookies.
  const expected = expectedNextAuthCookies(HTTPS_AUTH_ORIGIN)
  const harness = createClearBffSessionHarness(cookieHeaderFor(expected.names))

  // When: the production clearBffSession runs.
  withAuthOrigin(HTTPS_AUTH_ORIGIN, harness.run)

  // Then: the full production matrix — __Host- only for csrf-token, __Secure- elsewhere — is expired.
  assert.equal(expected.useSecureCookies, true)
  assert.ok(expected.names.includes('__Host-next-auth.csrf-token'))
  assert.ok(expected.names.includes('__Secure-next-auth.session-token'))
  for (const name of expected.names) {
    assert.ok(
      harness.deletes.some(deletion => deletion.name === name),
      `missing deletion for production cookie ${name}`,
    )
  }
  for (const deletion of harness.deletes) {
    assert.equal(deletion.options.secure, true, `${deletion.name} must keep Secure on an https origin`)
  }
})

test('clearBffSession never emits invalid __Host- combinations', () => {
  // Given: an HTTPS origin and every valid production cookie plus session-token chunks.
  const names = [
    ...expectedNextAuthCookies(HTTPS_AUTH_ORIGIN).names,
    '__Secure-next-auth.session-token.0',
    '__Secure-next-auth.session-token.1',
  ]
  const harness = createClearBffSessionHarness(cookieHeaderFor(names))

  // When: the production clearBffSession runs.
  withAuthOrigin(HTTPS_AUTH_ORIGIN, harness.run)

  // Then: no emitted name pairs __Host- with anything except csrf-token.
  const invalid = harness.deletes.filter(
    deletion => deletion.name.startsWith('__Host-next-auth.') && deletion.name !== '__Host-next-auth.csrf-token',
  )
  assert.deepEqual(invalid, [])
})

test('clearBffSession expires every session-token chunk present in the incoming Cookie header', () => {
  // Given: a chunked production session token (base name plus .0 and .1 fragments).
  const chunked = [
    '__Secure-next-auth.session-token',
    '__Secure-next-auth.session-token.0',
    '__Secure-next-auth.session-token.1',
  ]
  const harness = createClearBffSessionHarness(cookieHeaderFor(chunked))

  // When: the production clearBffSession runs.
  withAuthOrigin(HTTPS_AUTH_ORIGIN, harness.run)

  // Then: the base name and every fragment are targeted.
  for (const name of chunked) {
    assert.ok(
      harness.deletes.some(deletion => deletion.name === name),
      `missing deletion for session-token cookie ${name}`,
    )
  }
})

test('clearBffSession targets the actual incoming cookie names, not only a hard-coded list', () => {
  // Given: an HTTPS origin and a request carrying both stale unprefixed and production names.
  const incoming = [
    'next-auth.session-token',
    '__Secure-next-auth.session-token',
    '__Host-next-auth.csrf-token',
    '__Secure-next-auth.callback-url',
    '__Secure-next-auth.pkce.code_verifier',
    '__Secure-next-auth.state',
    '__Secure-next-auth.nonce',
  ]
  const harness = createClearBffSessionHarness(cookieHeaderFor(incoming))

  // When: the production clearBffSession runs.
  withAuthOrigin(HTTPS_AUTH_ORIGIN, harness.run)

  // Then: every incoming NextAuth cookie is expired, whatever its prefix.
  for (const name of incoming) {
    assert.ok(
      harness.deletes.some(deletion => deletion.name === name),
      `missing deletion for incoming cookie ${name}`,
    )
  }
})

test('clearBffSession expires cookies with path=/, httpOnly, sameSite=lax, maxAge=0 and no Domain', () => {
  // Given: any request carrying NextAuth cookies.
  const harness = createClearBffSessionHarness(cookieHeaderFor(expectedNextAuthCookies(HTTP_AUTH_ORIGIN).names))

  // When: the production clearBffSession runs.
  withAuthOrigin(HTTP_AUTH_ORIGIN, harness.run)

  // Then: every deletion matches name+path scoping, expires immediately, and sets no Domain.
  assert.ok(harness.deletes.length > 0)
  for (const deletion of harness.deletes) {
    assert.equal(deletion.options.path, '/', `${deletion.name} path`)
    assert.equal(deletion.options.httpOnly, true, `${deletion.name} httpOnly`)
    assert.equal(deletion.options.sameSite, 'lax', `${deletion.name} sameSite`)
    assert.equal(deletion.options.maxAge, 0, `${deletion.name} maxAge`)
    assert.equal(deletion.options.domain, undefined, `${deletion.name} must not set Domain`)
  }
})
