import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isRegisterResponse } from '../../server/utils/auth-validators'
import { buildRegisterRouteHarness } from './helpers'

const SECRET_A = 'a'.repeat(64)
const SECRET_B = 'b'.repeat(64)

test('accepted registration uses the fixed public response and registration-only cookie', async () => {
  const harness = buildRegisterRouteHarness({ continuation_secret: SECRET_A })
  assert.deepEqual(await harness.run(), { status: 'accepted' })
  assert.equal(harness.responseStatus(), 202)
  assert.deepEqual(harness.responseHeaders, { 'Cache-Control': 'no-store' })
  assert.equal(harness.setCookies.length, 1)
  assert.deepEqual(harness.setCookies[0], {
    name: '__Host-atlas-registration-continuation',
    value: SECRET_A,
    options: { httpOnly: true, sameSite: 'lax', secure: true, path: '/', maxAge: 86400 },
  })
  assert.equal(harness.authCalls[0]?.path, '/auth/register')
  assert.deepEqual(harness.authCalls[0]?.options.body, {
    first_name: 'New User',
    last_name: 'Example',
    email: 'new-user@example.com',
    password: 'Password123',
    turnstile_token: 'test-turnstile-token',
  })
})

test('existing and new registrations are indistinguishable at the public BFF boundary', async () => {
  const existing = buildRegisterRouteHarness({ continuation_secret: SECRET_A })
  const fresh = buildRegisterRouteHarness({ continuation_secret: SECRET_B })
  const existingBody = await existing.run()
  const freshBody = await fresh.run()

  assert.deepEqual(existingBody, freshBody)
  assert.equal(existing.responseStatus(), fresh.responseStatus())
  assert.deepEqual(existing.responseHeaders, fresh.responseHeaders)
  assert.equal(existing.setCookies.length, fresh.setCookies.length)
  assert.equal(existing.setCookies[0]?.name, fresh.setCookies[0]?.name)
  assert.deepEqual(existing.setCookies[0]?.options, fresh.setCookies[0]?.options)
  assert.equal(existing.setCookies[0]?.value.length, fresh.setCookies[0]?.value.length)
  assert.equal(existing.clearCookies.length, 0)
  assert.equal(fresh.clearCookies.length, 0)
  assert.equal(JSON.stringify(existingBody), '{"status":"accepted"}')
})

test('registration input validation rejects missing names before AuthServer', async () => {
  for (const requestBody of [
    { email: 'new-user@example.com', password: 'Password123', lastName: 'Example' },
    { email: 'new-user@example.com', password: 'Password123', firstName: 'New User' },
    { email: 'new-user@example.com', password: 'Password123', firstName: '   ', lastName: 'Example' },
  ]) {
    const harness = buildRegisterRouteHarness({ continuation_secret: SECRET_A }, undefined, { requestBody })
    assert.deepEqual(await harness.run(), { error: 'VALIDATION_ERROR' })
    assert.equal(harness.authCalls.length, 0)
  }
})

test('register trims name boundaries and preserves Unicode names', async () => {
  const harness = buildRegisterRouteHarness({ continuation_secret: SECRET_A }, undefined, {
    requestBody: {
      email: 'new-user@example.com', password: 'Password123',
      firstName: '  María  José  ', lastName: '  Анна-Мария  ',
    },
  })
  await harness.run()
  assert.equal(harness.authCalls[0]?.options.body?.first_name, 'María  José')
  assert.equal(harness.authCalls[0]?.options.body?.last_name, 'Анна-Мария')
})

test('register enforces the 100 Unicode-code-point name boundary', async () => {
  for (const [field, value, shouldPass] of [
    ['firstName', 'é'.repeat(100), true],
    ['lastName', '山'.repeat(100), true],
    ['firstName', 'é'.repeat(101), false],
    ['lastName', '山'.repeat(101), false],
  ] as const) {
    const harness = buildRegisterRouteHarness({ continuation_secret: SECRET_A }, undefined, {
      requestBody: {
        email: 'new-user@example.com', password: 'Password123',
        firstName: field === 'firstName' ? value : 'First',
        lastName: field === 'lastName' ? value : 'Last',
      },
    })
    await harness.run()
    assert.equal(harness.authCalls.length > 0, shouldPass, field)
  }
})

test('AuthServer registration response accepts only a fixed-length opaque continuation', () => {
  assert.equal(isRegisterResponse({ continuation_secret: SECRET_A }), true)
  assert.equal(isRegisterResponse({ continuation_secret: SECRET_A, challenge_token: 'leak' }), false)
  assert.equal(isRegisterResponse({ continuation_secret: 'short' }), false)
  assert.equal(isRegisterResponse({ continuation_secret: 'g'.repeat(64) }), false)
  assert.equal(isRegisterResponse({ message: 'duplicate or new' }), false)
})
