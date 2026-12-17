import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.ADMIN_MUTATION_WEB_ORIGIN ?? 'http://127.0.0.1:38761'
const repositoryRoot = resolve(process.cwd(), '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const cookieName = 'next-auth.session-token'
const route = '/api/bff/admin/operation-references'

let fixtures
let testSecret
let browser
let issuedCookies = []

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(record(value), `the ${label} runtime fixture should exist`)
  for (const key of ['id', 'access', 'refresh', 'email']) {
    assert.equal(typeof value[key], 'string', `the ${label} fixture should contain ${key}`)
    assert.ok(value[key].length > 0, `the ${label} fixture ${key} should be nonempty`)
  }
  return value
}

async function sessionCookie(label) {
  const current = fixture(label)
  const value = await encode({
    secret: testSecret,
    token: {
      user: { id: current.id, email: current.email },
      tokens: { accessToken: current.access, refreshToken: current.refresh },
    },
    maxAge: 3600,
  })
  issuedCookies.push(value)
  return value
}

async function request(label, options = {}) {
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await sessionCookie(label),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const headers = { 'Content-Type': 'application/json', ...options.headers }
    if (!options.omitOrigin && !Object.hasOwn(headers, 'Origin') && !Object.hasOwn(headers, 'origin')) {
      headers.Origin = origin
    }
    const response = await context.request.fetch(new URL(route, origin).href, {
      method: 'POST',
      timeout: 20_000,
      headers,
      data: options.raw ?? JSON.stringify(options.body ?? intent()),
    })
    const text = await response.text()
    let body
    try { body = JSON.parse(text) } catch { body = undefined }
    return { response, body, text }
  } finally {
    await context.close()
  }
}

function intent() {
  const target = fixture('user')
  return {
    action: 'suspend_account',
    target_user_id: target.id,
    expected_target: {
      assigned_role: 'user',
      status: 'active',
      email_verified: true,
      email: target.email,
    },
    parameters: {},
  }
}

function noCredentialMaterial(text) {
  assert.ok(!text.includes(testSecret), 'response must not contain the Auth.js signing secret')
  for (const value of issuedCookies) assert.ok(!text.includes(value), 'response must not contain a sealed session cookie')
  for (const value of Object.values(fixtures)) {
    for (const key of ['access', 'refresh']) {
      if (typeof value[key] === 'string') assert.ok(!text.includes(value[key]), `response must not contain ${key} credentials`)
    }
  }
}

function assertNoSessionCookieDeletion(response) {
  const values = response.headersArray()
    .filter(header => header.name.toLowerCase() === 'set-cookie')
    .map(header => header.value)
  assert.equal(values.some(value => value.includes('next-auth.session-token') && /max-age=0|expires=/i.test(value)), false)
}

function sessionCookieHeaders(response) {
  return response.headersArray()
    .filter(header => header.name.toLowerCase() === 'set-cookie')
    .map(header => header.value)
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  testSecret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(testSecret.length > 0, 'the task-owned S05a Web runtime should be ready')
  fixture('admin')
  fixture('support')
  fixture('user')
  fixture('expiredMutation')
  browser = await chromium.launch({
    headless: true,
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium',
  })
})

after(async () => {
  if (browser) await browser.close()
  fixtures = undefined
  testSecret = undefined
  issuedCookies = []
})

test('admin can prepare an operation reference and receives only the opaque reference DTO', async () => {
  const { response, body, text } = await request('admin')
  assert.equal(response.status(), 200)
  assert.deepEqual(Object.keys(body).sort(), ['expires_at', 'operation_id', 'tag'])
  assert.match(body.operation_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i)
  assert.ok(Number.isFinite(Date.parse(body.expires_at)))
  assert.match(body.tag, /^[0-9a-f]{64}$/)
  assert.match(response.headers()['cache-control'] ?? '', /private/i)
  assert.match(response.headers()['cache-control'] ?? '', /no-store/i)
  noCredentialMaterial(text)
  assertNoSessionCookieDeletion(response)
})

test('operation preparation rejects invalid origin and hostile request metadata before authority use', async () => {
  for (const [label, headers] of [
    ['null Origin', { Origin: 'null' }],
    ['cross-origin Origin', { Origin: 'https://attacker.invalid' }],
    ['empty Origin', { Origin: '' }],
    ['caller Authorization', { Origin: origin, Authorization: 'Bearer forged' }],
    ['spoofed canonical client IP', { Origin: origin, 'X-Auth-Client-IP': '192.0.2.99' }],
  ]) {
    const { response, text } = await request('admin', { headers })
    assert.ok(response.status() >= 400 && response.status() < 500, `${label} should be rejected with 4xx, got ${response.status()}`)
    noCredentialMaterial(text)
    assertNoSessionCookieDeletion(response)
  }
  {
    const { response, text } = await request('admin', { omitOrigin: true })
    assert.ok(response.status() >= 400 && response.status() < 500)
    noCredentialMaterial(text)
    assertNoSessionCookieDeletion(response)
  }
})

test('same-origin Referer is accepted when Origin is absent', async () => {
  const { response, body, text } = await request('admin', {
    omitOrigin: true,
    headers: { Referer: `${origin}/admin/users` },
  })
  assert.equal(response.status(), 200)
  assert.deepEqual(Object.keys(body).sort(), ['expires_at', 'operation_id', 'tag'])
  assert.match(response.headers()['cache-control'] ?? '', /private/i)
  assert.match(response.headers()['cache-control'] ?? '', /no-store/i)
  noCredentialMaterial(text)
  assertNoSessionCookieDeletion(response)
})

test('valid Origin remains authoritative when Referer and forwarded host disagree', async () => {
  const { response, body, text } = await request('admin', {
    headers: { Origin: origin, Referer: 'https://attacker.invalid/', 'X-Forwarded-Host': 'attacker.invalid' },
  })
  assert.equal(response.status(), 200)
  assert.deepEqual(Object.keys(body).sort(), ['expires_at', 'operation_id', 'tag'])
  noCredentialMaterial(text)
  assertNoSessionCookieDeletion(response)
})

test('missing Origin with an untrusted Referer is rejected', async () => {
  const { response, text } = await request('admin', {
    omitOrigin: true,
    headers: { Referer: 'https://attacker.invalid/admin/users' },
  })
  assert.ok(response.status() >= 400 && response.status() < 500)
  noCredentialMaterial(text)
  assertNoSessionCookieDeletion(response)
})

test('preparation refreshes an expired access token while preserving the ordinary Auth.js identity', async () => {
  const current = fixture('expiredMutation')
  const context = await browser.newContext()
  const cookie = await sessionCookie('expiredMutation')
  await context.addCookies([{
    name: cookieName,
    value: cookie,
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  try {
    const prepared = await context.request.fetch(new URL(route, origin).href, {
      method: 'POST',
      timeout: 20_000,
      headers: { Origin: origin, 'Content-Type': 'application/json' },
      data: JSON.stringify(intent()),
    })
    const preparationText = await prepared.text()
    const reference = JSON.parse(preparationText)
    assert.equal(prepared.status(), 200)
    assert.deepEqual(Object.keys(reference).sort(), ['expires_at', 'operation_id', 'tag'])
    assert.match(reference.operation_id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i)
    const setCookies = sessionCookieHeaders(prepared)
    assert.ok(setCookies.some(value => value.includes(cookieName) && !/max-age=0/i.test(value)), 'refresh should issue the rotated Auth.js cookie')
    noCredentialMaterial(preparationText)

    const session = await context.request.get(new URL('/api/auth/session', origin).href, { timeout: 20_000 })
    const sessionText = await session.text()
    const sessionBody = JSON.parse(sessionText)
    assert.equal(session.status(), 200)
    assert.equal(sessionBody.user?.id, current.id)
    assert.equal(Object.hasOwn(sessionBody.user ?? {}, 'accessToken'), false)
    assert.equal(Object.hasOwn(sessionBody.user ?? {}, 'refreshToken'), false)
    noCredentialMaterial(sessionText)
  } finally {
    await context.close()
  }
})

test('operation preparation rejects malformed or non-strict intents without returning a reference', async () => {
  const valid = intent()
  const cases = [
    { body: { ...valid, extra_authority: true } },
    { body: { ...valid, target_user_id: 'not-a-uuid' } },
    { body: { ...valid, expected_target: { ...valid.expected_target, role_source: 'database' } } },
    { body: { ...valid, parameters: { target_user_id: valid.target_user_id } } },
    { body: { ...valid, action: 'make_owner' } },
    { raw: '{"action":"suspend_account","action":"disable_account"}' },
    { raw: `{"action":"suspend_account","target_user_id":"${valid.target_user_id}","expected_target":{"assigned_role":"user","status":"active","email_verified":true,"email":"target@example.test","email":"attacker@example.test"},"parameters":{}}` },
    { raw: `{"action":"suspend_account","target_user_id":"${valid.target_user_id}","expected_target":{},"parameters":{},"unexpected":"${'x'.repeat(9000)}"}` },
  ]
  for (const input of cases) {
    const { response, body, text } = await request('admin', input)
    assert.ok(response.status() >= 400 && response.status() < 500)
    assert.equal(record(body) && Object.hasOwn(body, 'operation_id'), false)
    noCredentialMaterial(text)
    assertNoSessionCookieDeletion(response)
  }
})

test('support credentials are denied without exposing a reference or clearing ordinary authentication', async () => {
  const { response, body, text } = await request('support')
  assert.ok(response.status() === 403 || response.status() === 404)
  assert.equal(record(body) && Object.hasOwn(body, 'operation_id'), false)
  noCredentialMaterial(text)
  assertNoSessionCookieDeletion(response)
})
