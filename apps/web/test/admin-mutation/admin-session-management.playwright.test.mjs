import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium, request } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const apiOrigin = 'http://127.0.0.1:38762'
const repositoryRoot = resolve(process.cwd(), '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05b-b04-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const cookieName = 'next-auth.session-token'
const referenceRoute = '/api/bff/admin/operation-references'

let fixtures
let testSecret
let browser
let issuedCookies = []

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(value && typeof value === 'object' && !Array.isArray(value), `the ${label} fixture should be an object`)
  for (const key of ['id', 'session', 'access', 'refresh', 'email', 'password', 'totpSecret']) {
    assert.equal(typeof value[key], 'string', `the ${label} fixture should contain ${key}`)
    assert.ok(value[key].length > 0, `the ${label} fixture ${key} should be nonempty`)
  }
  return value
}

async function sessionCookie(label, tokenOverride) {
  const current = fixture(label)
  const token = await encode({
    secret: testSecret,
    token: { user: { id: current.id, email: current.email }, tokens: { accessToken: tokenOverride ?? current.access, refreshToken: current.refresh } },
    maxAge: 3600,
  })
  issuedCookies.push(token)
  return token
}

async function browserRequest(label, path, { method = 'GET', body, query = '', headers = {}, tokenOverride } = {}) {
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName, value: await sessionCookie(label, tokenOverride), url: origin, httpOnly: true, sameSite: 'Lax',
    }])
    const response = await context.request.fetch(`${origin}${path}${query}`, {
      method, timeout: 25_000, maxRedirects: 0,
      headers: { Origin: origin, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
      data: body === undefined ? undefined : JSON.stringify(body),
    })
    const text = await response.text()
    let payload
    try { payload = JSON.parse(text) } catch { payload = undefined }
    return { context, response, payload, text }
  } catch (error) {
    await context.close()
    throw error
  }
}

function expectedTarget(target) {
  return { assigned_role: 'user', status: 'active', email_verified: true, email: target.email }
}

function totp(secretHex, now = Date.now()) {
  const key = Buffer.from(secretHex, 'hex')
  assert.ok(key.length >= 10, 'fixture TOTP secret should be valid hex material')
  const counter = BigInt(Math.floor(now / 1000 / 30))
  const message = Buffer.alloc(8)
  message.writeBigUInt64BE(counter)
  const digest = createHmac('sha1', key).update(message).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 1_000_000).padStart(6, '0')
}

function psql(sql) {
  const executable = process.env.B04_PSQL
  const socket = process.env.B04_PG_SOCKET
  assert.ok(executable && socket, 'B04_PSQL and B04_PG_SOCKET must identify the task-owned PostgreSQL runtime')
  const result = spawnSync(executable, [
    '-h', socket, '-p', '38763', '-d', 'aa_b04_api', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
  ], { input: sql, encoding: 'utf8', timeout: 15_000, env: process.env })
  assert.equal(result.status, 0, 'scoped PostgreSQL readback should succeed')
  return result.stdout.trim()
}

function uuid(value) {
  assert.match(value, /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i)
  return `'${value}'::uuid`
}

function assertNoCredentialMaterial(text) {
  assert.ok(!text.includes(testSecret), 'response must not expose the Auth.js signing secret')
  for (const value of issuedCookies) assert.ok(!text.includes(value), 'response must not expose an Auth.js cookie')
  for (const actor of Object.values(fixtures)) {
    for (const key of ['access', 'refresh', 'password', 'totpSecret', 'expiredAccess']) {
      if (typeof actor[key] === 'string') assert.ok(!text.includes(actor[key]), `response must not expose ${key}`)
    }
  }
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  testSecret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(testSecret.length > 0, 'the task-owned Web runtime signing key should be available')
  for (const label of ['admin', 'support', 'sessionTarget', 'sibling', 'unrelated', 'inactive', 'expiredSelector']) fixture(label)
  browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium' })
})

after(async () => {
  if (browser) await browser.close()
  fixtures = undefined
  testSecret = undefined
  issuedCookies = []
})

test('C12 lists only eligible live target sessions with exact pagination and denies unauthorized selectors', async () => {
  const target = fixture('sessionTarget')
  const expectedIds = [fixture('sessionTarget').session, fixture('sibling').session].sort()
  const first = await browserRequest('admin', `/api/bff/admin/users/${target.id}/manageable-sessions`, { query: '?limit=1&offset=0' })
  try {
    assert.equal(first.response.status(), 200)
    const pageOne = first.payload
    assert.deepEqual(Object.keys(pageOne).sort(), ['has_more', 'items', 'limit', 'offset'])
    assert.equal(pageOne.limit, 1)
    assert.equal(pageOne.offset, 0)
    assert.equal(pageOne.items.length, 1)
    assert.equal(pageOne.items[0].state, 'active')
    assert.ok(!Object.hasOwn(pageOne.items[0], 'user_id'))
    assert.equal(pageOne.has_more, true)
    assert.match(first.response.headers()['cache-control'] ?? '', /private.*no-store/i)
    const pageTwo = await browserRequest('admin', `/api/bff/admin/users/${target.id}/manageable-sessions`, { query: '?limit=1&offset=1' })
    try {
      assert.equal(pageTwo.response.status(), 200)
      assert.deepEqual(Object.keys(pageTwo.payload).sort(), ['has_more', 'items', 'limit', 'offset'])
      assert.equal(pageTwo.payload.items.length, 1)
      assert.equal(pageTwo.payload.limit, 1)
      assert.equal(pageTwo.payload.offset, 1)
      assert.equal(pageTwo.payload.has_more, false)
      assert.deepEqual([pageOne.items[0].management_id, pageTwo.payload.items[0].management_id].sort(), expectedIds)
      assert.ok(!expectedIds.includes(fixture('expiredSelector').session), 'expired sessions must not appear in the manageable selector')
      assertNoCredentialMaterial(first.text + pageTwo.text)
    } finally { await pageTwo.context.close() }
  } finally { await first.context.close() }

  for (const selector of ['admin', 'owner']) {
    const denied = await browserRequest('admin', `/api/bff/admin/users/${fixture(selector).id}/manageable-sessions`, { query: '?limit=1&offset=0' })
    try { assert.equal(denied.response.status(), 404) } finally { await denied.context.close() }
  }
  const roleDenied = await browserRequest('support', `/api/bff/admin/users/${target.id}/manageable-sessions`, { query: '?limit=1&offset=0' })
  try { assert.equal(roleDenied.response.status(), 403) } finally { await roleDenied.context.close() }
  const malformedQuery = await browserRequest('admin', `/api/bff/admin/users/${target.id}/manageable-sessions`, { query: '?limit=51&offset=0' })
  try { assert.equal(malformedQuery.response.status(), 400) } finally { await malformedQuery.context.close() }
})

test('C13 prepares and confirms one exact session revocation with password and current TOTP', async () => {
  const actor = fixture('admin')
  const target = fixture('sessionTarget')
  const selected = fixture('sessionTarget')
  const sibling = fixture('sibling')
  const unrelated = fixture('unrelated')
  const expiredSelector = fixture('expiredSelector')
  const actionIntent = {
    action: 'revoke_session', target_user_id: target.id, expected_target: expectedTarget(target),
    parameters: { management_id: selected.session },
  }
  const prepared = await browserRequest('admin', referenceRoute, { method: 'POST', body: actionIntent })
  assert.equal(prepared.response.status(), 200)
  assert.equal(typeof prepared.payload.operation_id, 'string')
  const reference = prepared.payload
  await prepared.context.close()

  const path = `/api/bff/admin/users/${target.id}/sessions/${selected.session}/revoke`
  const body = {
    operation_reference: reference,
    expected_target: actionIntent.expected_target,
    confirmation: { password: actor.password, totp_code: totp(actor.totpSecret) },
  }
  const supportDenied = await browserRequest('support', `/api/bff/admin/users/${target.id}/sessions/${selected.session}/revoke`, {
    method: 'POST', body: { ...body, confirmation: { password: fixture('support').password, totp_code: totp(fixture('support').totpSecret) } },
  })
  try { assert.equal(supportDenied.response.status(), 403) } finally { await supportDenied.context.close() }

  const expiredIntent = { ...actionIntent, parameters: { management_id: expiredSelector.session } }
  const expiredPrepared = await browserRequest('admin', referenceRoute, { method: 'POST', body: expiredIntent })
  assert.equal(expiredPrepared.response.status(), 403)
  assert.deepEqual(expiredPrepared.payload, { statusCode: 403, statusMessage: 'ADMIN_FORBIDDEN' })
  assert.equal(Object.hasOwn(expiredPrepared.payload ?? {}, 'operation_id'), false)
  await expiredPrepared.context.close()
  const expiredAttempt = await browserRequest('admin', `/api/bff/admin/users/${target.id}/sessions/${expiredSelector.session}/revoke`, {
    method: 'POST', body,
  })
  try {
    assert.equal(expiredAttempt.response.status(), 403)
    assert.deepEqual(expiredAttempt.payload, { statusCode: 403, statusMessage: 'ADMIN_FORBIDDEN' })
  } finally { await expiredAttempt.context.close() }

  const before = JSON.parse(psql(`SELECT json_build_object(
    'selected_tokens', (SELECT count(*) FROM public.refresh_tokens WHERE session_id=${uuid(selected.session)} AND revoked_at IS NULL),
    'sibling_tokens', (SELECT count(*) FROM public.refresh_tokens WHERE session_id=${uuid(sibling.session)} AND revoked_at IS NULL),
    'unrelated_tokens', (SELECT count(*) FROM public.refresh_tokens WHERE session_id=${uuid(unrelated.session)} AND revoked_at IS NULL)
  );`))
  assert.ok(before.selected_tokens > 0 && before.sibling_tokens > 0 && before.unrelated_tokens > 0)

  const wrongSelector = await browserRequest('admin', `/api/bff/admin/users/${target.id}/sessions/${sibling.session}/revoke`, { method: 'POST', body })
  try {
    assert.equal(wrongSelector.response.status(), 400)
    assert.deepEqual(wrongSelector.payload, { statusCode: 400, statusMessage: 'ADMIN_INVALID_REQUEST' })
  } finally { await wrongSelector.context.close() }
  const foreignSelector = await browserRequest('admin', `/api/bff/admin/users/${target.id}/sessions/${unrelated.session}/revoke`, { method: 'POST', body })
  try {
    assert.equal(foreignSelector.response.status(), 403)
    assert.deepEqual(foreignSelector.payload, { statusCode: 403, statusMessage: 'ADMIN_FORBIDDEN' })
  } finally { await foreignSelector.context.close() }
  const selectedBefore = psql(`SELECT count(*) FROM public.sessions WHERE id=${uuid(selected.session)} AND revoked_at IS NULL`).trim()
  assert.equal(selectedBefore, '1', 'selector mismatch must not revoke a session')
  const deniedLedger = JSON.parse(psql(`SELECT json_build_object(
    'admin_proof', (SELECT count(*) FROM public.administrative_action_proofs WHERE id=${uuid(reference.operation_id)}),
    'admin_audit', (SELECT count(*) FROM public.administrative_audit_events WHERE event_id=${uuid(reference.operation_id)})
  );`))
  assert.deepEqual(deniedLedger, { admin_proof: 0, admin_audit: 0 })

  const committed = await browserRequest('admin', path, { method: 'POST', body, tokenOverride: actor.expiredAccess })
  try {
    assert.equal(committed.response.status(), 200)
    assert.deepEqual(committed.payload, { operation_id: reference.operation_id, outcome: 'committed' })
    assertNoCredentialMaterial(committed.text)
    assert.ok(committed.response.headersArray().some(header => header.name.toLowerCase() === 'set-cookie' && header.value.includes(cookieName)), 'expired API access should refresh the same Auth.js session')
  } finally { await committed.context.close() }

  const readback = JSON.parse(psql(`SELECT json_build_object(
    'selected_session', (SELECT count(*) FROM public.sessions WHERE id=${uuid(selected.session)} AND revoked_at IS NOT NULL),
    'sibling_live', (SELECT count(*) FROM public.sessions WHERE id=${uuid(sibling.session)} AND revoked_at IS NULL),
    'unrelated_live', (SELECT count(*) FROM public.sessions WHERE id=${uuid(unrelated.session)} AND revoked_at IS NULL),
    'selected_tokens_live', (SELECT count(*) FROM public.refresh_tokens WHERE session_id=${uuid(selected.session)} AND revoked_at IS NULL),
    'sibling_tokens_live', (SELECT count(*) FROM public.refresh_tokens WHERE session_id=${uuid(sibling.session)} AND revoked_at IS NULL),
    'unrelated_tokens_live', (SELECT count(*) FROM public.refresh_tokens WHERE session_id=${uuid(unrelated.session)} AND revoked_at IS NULL),
    'proofs', (SELECT count(*) FROM public.administrative_action_proofs WHERE id=${uuid(reference.operation_id)} AND actor_user_id=${uuid(actor.id)} AND actor_session_id=${uuid(actor.session)} AND target_user_id=${uuid(target.id)} AND action='revoke_session' AND consumed_at IS NOT NULL),
    'audits', (SELECT count(*) FROM public.administrative_audit_events WHERE event_id=${uuid(reference.operation_id)} AND request_id=${uuid(reference.operation_id)} AND correlation_id=${uuid(reference.operation_id)} AND actor_user_id=${uuid(actor.id)} AND actor_session_id=${uuid(actor.session)} AND target_user_id=${uuid(target.id)} AND target_session_id=${uuid(selected.session)} AND action='sessions_revoked' AND before_session_state='live' AND after_session_state='revoked' AND outcome='success')
  );`))
  assert.equal(readback.selected_session, 1)
  assert.equal(readback.sibling_live, 1)
  assert.equal(readback.unrelated_live, 1)
  assert.equal(readback.selected_tokens_live, 0)
  assert.equal(readback.sibling_tokens_live, before.sibling_tokens)
  assert.equal(readback.unrelated_tokens_live, before.unrelated_tokens)
  assert.equal(readback.proofs, 1)
  assert.equal(readback.audits, 1)

  const remaining = await browserRequest('admin', `/api/bff/admin/users/${target.id}/manageable-sessions`, { query: '?limit=50&offset=0' })
  try {
    assert.equal(remaining.response.status(), 200)
    assert.deepEqual(remaining.payload.items.map(item => item.management_id), [sibling.session])
    assert.equal(remaining.payload.has_more, false)
    assertNoCredentialMaterial(remaining.text)
  } finally { await remaining.context.close() }

  for (const label of ['sessionTarget', 'sibling', 'unrelated']) {
    const current = fixture(label)
    const apiContext = await request.newContext({ maxRedirects: 0 })
    try {
      const auth = await apiContext.get(`${apiOrigin}/auth/me`, { headers: { Authorization: `Bearer ${current.access}` }, timeout: 15_000 })
      assert.equal(auth.status(), label === 'sessionTarget' ? 401 : 200, 'ordinary authentication should reject only the selected session')
    } finally { await apiContext.dispose() }
  }
})
