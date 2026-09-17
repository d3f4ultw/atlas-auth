import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isRegisterResponse } from '../../server/utils/auth-validators'
import { buildRegisterRouteHarness } from './helpers'

const REGISTER_MESSAGE = 'If this email can be registered, the next steps have been initiated.'
const CHALLENGE_TOKEN = '550e8400-e29b-41d4-a716-446655440000'
const TEST_CHALLENGE_COOKIE_NAME = 'new-product.challenge-token'

test('register normalizes token-present and message-only AuthServer responses to the same neutral result', async () => {
  const outcomes = []

  for (const response of [
    { message: REGISTER_MESSAGE, challenge_token: CHALLENGE_TOKEN },
    { message: REGISTER_MESSAGE },
  ]) {
    // Given: the browser has a stale challenge cookie and AuthServer accepts
    // registration with either of its private response shapes.
    const staleToken = 'stale-challenge-token'
    const harness = buildRegisterRouteHarness(
      response,
      TEST_CHALLENGE_COOKIE_NAME + '=' + staleToken,
      { challengeCookieName: TEST_CHALLENGE_COOKIE_NAME },
    )

    // When: the BFF handles the accepted AuthServer response.
    const result = await harness.run()

    // Then: the browser sees only the neutral contract and a deleted cookie.
    assert.deepEqual(result, { status: 'ok' })
    assert.equal(JSON.stringify(result), '{"status":"ok"}')
    assert.doesNotMatch(JSON.stringify(result), new RegExp(CHALLENGE_TOKEN))
    assert.doesNotMatch(JSON.stringify(result), /requiresEmailVerification/)
    assert.deepEqual(harness.setCookieHeaders, [])
    assert.deepEqual(harness.clearCookieHeaders, [
      TEST_CHALLENGE_COOKIE_NAME + '=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax',
    ])
    assert.equal(harness.clearCookies.length, 1)
    assert.equal(harness.authCalls[0]?.path, '/auth/register')
    assert.equal(harness.authCalls[0]?.options.validate?.({ message: REGISTER_MESSAGE }), true)
    assert.deepEqual(harness.authCalls[0]?.options.body, {
      first_name: 'New User',
      last_name: 'Example',
      email: 'new-user@example.com',
      password: 'Password123',
      turnstile_token: 'test-turnstile-token',
    })
    assert.equal('name' in (harness.authCalls[0]?.options.body ?? {}), false)

    outcomes.push({ result, setCookieHeaders: harness.setCookieHeaders, clearCookieHeaders: harness.clearCookieHeaders })
  }

  assert.deepEqual(outcomes[0], outcomes[1])
})

test('register rejects missing and whitespace-only name parts before calling AuthServer', async () => {
  for (const requestBody of [
    { email: 'new-user@example.com', password: 'Password123', lastName: 'Example' },
    { email: 'new-user@example.com', password: 'Password123', firstName: 'New User' },
    { email: 'new-user@example.com', password: 'Password123', firstName: '   ', lastName: 'Example' },
    { email: 'new-user@example.com', password: 'Password123', firstName: 'New User', lastName: '\t' },
  ]) {
    const harness = buildRegisterRouteHarness(
      { message: REGISTER_MESSAGE },
      undefined,
      { challengeCookieName: TEST_CHALLENGE_COOKIE_NAME, requestBody },
    )

    assert.deepEqual(await harness.run(), { error: 'VALIDATION_ERROR' })
    assert.equal(harness.authCalls.length, 0)
  }
})

test('register trims name boundaries and preserves internal whitespace and Unicode', async () => {
  const harness = buildRegisterRouteHarness(
    { message: REGISTER_MESSAGE },
    undefined,
    {
      challengeCookieName: TEST_CHALLENGE_COOKIE_NAME,
      requestBody: {
        email: 'new-user@example.com',
        password: 'Password123',
        firstName: '  María  José  ',
        lastName: '  Анна-Мария  ',
      },
    },
  )

  await harness.run()

  assert.deepEqual(harness.authCalls[0]?.options.body, {
    first_name: 'María  José',
    last_name: 'Анна-Мария',
    email: 'new-user@example.com',
    password: 'Password123',
    turnstile_token: undefined,
  })
})

test('register enforces the 100 Unicode-code-point boundary for both parts', async () => {
  for (const [field, value, shouldPass] of [
    ['firstName', 'é'.repeat(100), true],
    ['lastName', '山'.repeat(100), true],
    ['firstName', 'é'.repeat(101), false],
    ['lastName', '山'.repeat(101), false],
  ] as const) {
    const requestBody = {
      email: 'new-user@example.com',
      password: 'Password123',
      firstName: field === 'firstName' ? value : 'First',
      lastName: field === 'lastName' ? value : 'Last',
    }
    const harness = buildRegisterRouteHarness(
      { message: REGISTER_MESSAGE },
      undefined,
      { challengeCookieName: TEST_CHALLENGE_COOKIE_NAME, requestBody },
    )

    await harness.run()
    assert.equal(harness.authCalls.length > 0, shouldPass, `${field} boundary`)
  }
})

for (const scenario of ['duplicate registration', 'delivery failure'] as const) {
  test(`register clears a stale challenge cookie for ${scenario} and returns neutral ok`, async () => {
    // Given: AuthServer returns its message-only response and the browser has a stale challenge.
    const staleToken = 'stale-challenge-token'
    const harness = buildRegisterRouteHarness(
      { message: REGISTER_MESSAGE },
      TEST_CHALLENGE_COOKIE_NAME + '=' + staleToken,
      { challengeCookieName: TEST_CHALLENGE_COOKIE_NAME },
    )

    // When: the BFF register route handles the neutral AuthServer response.
    const result = await harness.run()

    // Then: the browser receives exactly ok, with a clearing cookie and no replacement.
    assert.deepEqual(result, { status: 'ok' })
    assert.equal(JSON.stringify(result), '{"status":"ok"}')
    assert.doesNotMatch(JSON.stringify(result), new RegExp(staleToken))
    assert.deepEqual(harness.setCookieHeaders, [])
    assert.deepEqual(harness.clearCookieHeaders, [
      TEST_CHALLENGE_COOKIE_NAME + '=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax',
    ])
    assert.equal(harness.clearCookies.length, 1)
  })
}

test('register response validator accepts message-only and token-present payloads', () => {
  // Given: the two AuthServer response shapes allowed at the BFF boundary.
  const messageOnly = { message: REGISTER_MESSAGE }
  const tokenPresent = { message: REGISTER_MESSAGE, challenge_token: CHALLENGE_TOKEN }

  // When/Then: both valid shapes pass the validator without widening browser data.
  assert.equal(isRegisterResponse(messageOnly), true)
  assert.equal(isRegisterResponse(tokenPresent), true)
})

for (const [field, value] of [
  ['user', { id: 'user-1', email: 'user@example.com' }],
  ['session', { id: 'session-1' }],
  ['tokens', { access_token: 'access-secret', refresh_token: 'refresh-secret' }],
  ['access_token', 'access-secret'],
  ['refresh_token', 'refresh-secret'],
  ['challenge_type', 'email_verification_login'],
] as const) {
  test(`register response validator rejects leaked ${field} data`, () => {
    // Given: a message response with one forbidden AuthServer field.
    const payload = { message: REGISTER_MESSAGE, [field]: value }

    // When/Then: the boundary rejects the leaked credential or server field.
    assert.equal(isRegisterResponse(payload), false)
  })
}

for (const malformedToken of [undefined, null, 42, {}, []] as const) {
  test(`register response validator rejects malformed challenge_token ${String(malformedToken)}`, () => {
    // Given: a response whose optional challenge token is not a string.
    const payload = { message: REGISTER_MESSAGE, challenge_token: malformedToken }

    // When/Then: malformed token values cannot cross the AuthServer boundary.
    assert.equal(isRegisterResponse(payload), false)
  })
}
