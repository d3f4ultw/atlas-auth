import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const repositoryRoot = resolve(process.cwd(), '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05b-b03-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const cookieName = 'next-auth.session-token'
const referenceRoute = '/api/bff/admin/operation-references'

let fixtures
let testSecret
let browser
let issuedCookies = []

function assertRecord(value, label) {
  assert.ok(value !== null && typeof value === 'object' && !Array.isArray(value), `${label} should be an object`)
}

function fixture(label) {
  const value = fixtures?.[label]
  assertRecord(value, `the ${label} fixture`)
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
    token: {
      user: { id: current.id, email: current.email },
      tokens: { accessToken: tokenOverride ?? current.access, refreshToken: current.refresh },
    },
    maxAge: 3600,
  })
  issuedCookies.push(token)
  return token
}

async function browserRequest(label, path, { method = 'POST', body, headers = {}, tokenOverride } = {}) {
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await sessionCookie(label, tokenOverride),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const response = await context.request.fetch(new URL(path, origin).href, {
      method,
      timeout: 25_000,
      maxRedirects: 0,
      headers: { Origin: origin, 'Content-Type': 'application/json', ...headers },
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

function expectedTarget(target, status = 'active', assignedRole = 'user') {
  return {
    assigned_role: assignedRole,
    status,
    email_verified: true,
    email: target.email,
  }
}

function intent(action, target, status = 'active', assignedRole = 'user', parameters = {}) {
  return {
    action,
    target_user_id: target.id,
    expected_target: expectedTarget(target, status, assignedRole),
    parameters,
  }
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

async function prepare(actorLabel, actionIntent, options = {}) {
  return browserRequest(actorLabel, referenceRoute, { ...options, body: actionIntent })
}

function effectRoute(action, targetId) {
  if (action === 'change_role') return { path: `/api/bff/admin/users/${targetId}/role`, method: 'PATCH' }
  if (action === 'suspend_account') return { path: `/api/bff/admin/users/${targetId}/suspend`, method: 'POST' }
  if (action === 'disable_account') return { path: `/api/bff/admin/users/${targetId}/disable`, method: 'POST' }
  if (action === 'reactivate_account') return { path: `/api/bff/admin/users/${targetId}/reactivate`, method: 'POST' }
  throw new Error('unsupported test action')
}

async function runEffect(actorLabel, action, target, status, assignedRole = 'user', parameters = {}, credentialOverrides = {}, requestOptions = {}) {
  const actionIntent = intent(action, target, status, assignedRole, parameters)
  const prepared = await prepare(actorLabel, actionIntent)
  assert.equal(prepared.response.status(), 200, 'preparation should succeed for the authorized actor')
  assert.deepEqual(Object.keys(prepared.payload ?? {}).sort(), ['expires_at', 'operation_id', 'tag'])
  const reference = prepared.payload
  await prepared.context.close()
  const endpoint = effectRoute(action, target.id)
  const actor = fixture(actorLabel)
  const credentials = {
    password: credentialOverrides.password ?? actor.password,
    totp_code: credentialOverrides.totp_code ?? totp(actor.totpSecret),
  }
  const body = {
    operation_reference: reference,
    expected_target: actionIntent.expected_target,
    ...(action === 'change_role' ? parameters : {}),
    confirmation: credentials,
  }
  const result = await browserRequest(actorLabel, endpoint.path, {
    method: endpoint.method,
    body,
    ...requestOptions,
  })
  return { ...result, reference, actionIntent, endpoint }
}

function psql(sql) {
  const executable = process.env.B03_PSQL
  const socket = process.env.B03_PG_SOCKET
  assert.ok(executable && socket, 'B03_PSQL and B03_PG_SOCKET must identify the task-owned PostgreSQL runtime')
  const result = spawnSync(executable, [
    '-h', socket, '-p', '38763', '-d', 'aa_b03_api', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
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

function assertAuthSessionRetained(response) {
  const setCookies = response.headersArray()
    .filter(header => header.name.toLowerCase() === 'set-cookie')
    .map(header => header.value)
  assert.equal(setCookies.some(value => value.includes(cookieName) && /max-age=0/i.test(value)), false)
}

function assertError(result, status, code) {
  assert.equal(result.response.status(), status)
  assert.deepEqual(result.payload, { statusCode: status, statusMessage: code })
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  testSecret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(testSecret.length > 0, 'the task-owned Web runtime signing key should be available')
  for (const label of ['owner', 'admin', 'support', 'roleTarget', 'suspendTarget', 'disableTarget']) fixture(label)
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

test('real browser BFF flow commits C07 and C09-C11 once with exact proof, audit, role, status, and session effects', async () => {
  const owner = fixture('owner')
  const admin = fixture('admin')
  const roleTarget = fixture('roleTarget')
  const suspendTarget = fixture('suspendTarget')
  const disableTarget = fixture('disableTarget')
  const beforeSessions = psql(`SELECT json_build_object(
    'suspend', (SELECT array_agg(id::text ORDER BY id) FROM public.sessions WHERE user_id=${uuid(suspendTarget.id)}),
    'disable', (SELECT array_agg(id::text ORDER BY id) FROM public.sessions WHERE user_id=${uuid(disableTarget.id)})
  );`)
  const created = []

  const role = await runEffect('owner', 'change_role', roleTarget, 'active', 'user', { previous_role: 'user', new_role: 'admin' })
  assert.equal(role.response.status(), 200)
  assert.deepEqual(role.payload, { operation_id: role.reference.operation_id, outcome: 'committed' })
  assert.ok(!role.text.includes(role.reference.tag) && !role.text.includes(owner.password), 'effect receipt must not expose reference or password material')
  created.push({ actor: owner, target: roleTarget, auditAction: 'role_changed', action: 'change_role', operationId: role.reference.operation_id, session: owner.session })
  await role.context.close()

  assert.equal(typeof admin.expiredAccess, 'string')
  const suspended = await runEffect('admin', 'suspend_account', suspendTarget, 'active', 'user', {}, {}, { tokenOverride: admin.expiredAccess })
  assert.equal(suspended.response.status(), 200)
  assert.deepEqual(suspended.payload, { operation_id: suspended.reference.operation_id, outcome: 'committed' })
  assert.ok(!suspended.text.includes(suspended.reference.tag) && !suspended.text.includes(admin.password), 'effect receipt must not expose reference or password material')
  assertAuthSessionRetained(suspended.response)
  assert.ok(suspended.response.headersArray().some(header => header.name.toLowerCase() === 'set-cookie' && header.value.includes(cookieName)), 'the same Auth.js session should receive refreshed tokens')
  created.push({ actor: admin, target: suspendTarget, auditAction: 'user_suspended', action: 'suspend_account', operationId: suspended.reference.operation_id, session: admin.session })
  await suspended.context.close()

  const disabled = await runEffect('admin', 'disable_account', disableTarget, 'active')
  assert.equal(disabled.response.status(), 200)
  assert.deepEqual(disabled.payload, { operation_id: disabled.reference.operation_id, outcome: 'committed' })
  assert.ok(!disabled.text.includes(disabled.reference.tag) && !disabled.text.includes(admin.password), 'effect receipt must not expose reference or password material')
  created.push({ actor: admin, target: disableTarget, auditAction: 'user_disabled', action: 'disable_account', operationId: disabled.reference.operation_id, session: admin.session })
  await disabled.context.close()

  const reactivated = await runEffect('admin', 'reactivate_account', suspendTarget, 'suspended')
  assert.equal(reactivated.response.status(), 200)
  assert.deepEqual(reactivated.payload, { operation_id: reactivated.reference.operation_id, outcome: 'committed' })
  assert.ok(!reactivated.text.includes(reactivated.reference.tag) && !reactivated.text.includes(admin.password), 'effect receipt must not expose reference or password material')
  created.push({ actor: admin, target: suspendTarget, auditAction: 'user_reactivated', action: 'reactivate_account', operationId: reactivated.reference.operation_id, session: admin.session })
  await reactivated.context.close()

  const rows = created.map(({ actor, target, auditAction, action, operationId, session }, index) => `
    SELECT ${index} AS effect_order,
      (SELECT count(*) FROM public.administrative_action_proofs p WHERE p.id=${uuid(operationId)} AND p.actor_user_id=${uuid(actor.id)} AND p.actor_session_id=${uuid(session)} AND p.target_user_id=${uuid(target.id)} AND p.action='${action}' AND p.consumed_at IS NOT NULL) AS consumed_proof_count,
      (SELECT count(*) FROM public.administrative_audit_events e WHERE e.event_id=${uuid(operationId)} AND e.request_id=${uuid(operationId)} AND e.correlation_id=${uuid(operationId)} AND e.actor_user_id=${uuid(actor.id)} AND e.actor_session_id=${uuid(session)} AND e.target_user_id=${uuid(target.id)} AND e.action='${auditAction}' AND e.outcome='success') AS success_audit_count,
      (SELECT json_build_object('before_role', e.before_role, 'after_role', e.after_role, 'before_status', e.before_status, 'after_status', e.after_status)
       FROM public.administrative_audit_events e WHERE e.event_id=${uuid(operationId)} AND e.request_id=${uuid(operationId)} AND e.correlation_id=${uuid(operationId)} AND e.actor_user_id=${uuid(actor.id)} AND e.actor_session_id=${uuid(session)} AND e.target_user_id=${uuid(target.id)} AND e.action='${auditAction}' AND e.outcome='success') AS audit_transition
  `).join(' UNION ALL ')
  const readback = JSON.parse(psql(`SELECT json_build_object(
    'effects', (SELECT json_agg(x ORDER BY effect_order) FROM (${rows}) x),
    'role', (SELECT json_build_object('role', role) FROM public.users WHERE id=${uuid(roleTarget.id)}),
    'suspend_status', (SELECT status FROM public.users WHERE id=${uuid(suspendTarget.id)}),
    'disable_status', (SELECT status FROM public.users WHERE id=${uuid(disableTarget.id)}),
    'suspend_sessions', (SELECT array_agg(id::text ORDER BY id) FROM public.sessions WHERE user_id=${uuid(suspendTarget.id)}),
    'disable_sessions', (SELECT array_agg(id::text ORDER BY id) FROM public.sessions WHERE user_id=${uuid(disableTarget.id)}),
    'revoked_sessions', (SELECT count(*) FROM public.sessions WHERE user_id IN (${uuid(suspendTarget.id)}, ${uuid(disableTarget.id)}) AND revoked_at IS NOT NULL),
    'admin_refresh_family', (SELECT json_build_object(
      'used', count(*) FILTER (WHERE used_at IS NOT NULL),
      'active', count(*) FILTER (WHERE used_at IS NULL AND revoked_at IS NULL),
      'reuse', count(*) FILTER (WHERE reuse_detected_at IS NOT NULL)
    ) FROM public.refresh_tokens WHERE session_id=${uuid(admin.session)} AND token_family_id=(SELECT token_family_id FROM public.refresh_tokens WHERE session_id=${uuid(admin.session)} AND token_hash='${createHash('sha256').update(admin.refresh, 'utf8').digest('hex')}'))
  );`))
  assert.equal(readback.effects.length, 4)
  for (const effect of readback.effects) {
    assert.equal(Number(effect.consumed_proof_count), 1)
    assert.equal(Number(effect.success_audit_count), 1)
  }
  assert.deepEqual(readback.effects[0].audit_transition, { before_role: 'user', after_role: 'admin', before_status: null, after_status: null })
  assert.deepEqual(readback.effects[1].audit_transition, { before_role: null, after_role: null, before_status: 'active', after_status: 'suspended' })
  assert.deepEqual(readback.effects[2].audit_transition, { before_role: null, after_role: null, before_status: 'active', after_status: 'disabled' })
  assert.deepEqual(readback.effects[3].audit_transition, { before_role: null, after_role: null, before_status: 'suspended', after_status: 'active' })
  assert.equal(readback.role.role, 'admin')
  assert.equal(readback.suspend_status, 'active')
  assert.equal(readback.disable_status, 'disabled')
  const initialSessionState = JSON.parse(beforeSessions)
  assert.ok(initialSessionState.suspend?.length > 0 && initialSessionState.disable?.length > 0, 'fixtures should have target sessions to verify')
  assert.deepEqual(readback.suspend_sessions, initialSessionState.suspend, 'account status transitions should preserve target session rows')
  assert.deepEqual(readback.disable_sessions, initialSessionState.disable, 'account status transitions should preserve target session rows')
  assert.equal(Number(readback.revoked_sessions), 0, 'C09-C11 must not revoke target sessions')
  assert.deepEqual(readback.admin_refresh_family, { used: 1, active: 1, reuse: 0 }, 'expired-access recovery should rotate exactly one token in the same session family')
})

test('wrong local factors, Support authority, mismatched intent, and hostile origin preserve auth and create no effects', async () => {
  const target = fixture('user')
  const preparedIntent = intent('suspend_account', target)
  const deniedReferences = []

  const wrongPassword = await runEffect('admin', 'suspend_account', target, 'active', 'user', {}, { password: 'definitely-wrong-password' })
  deniedReferences.push(wrongPassword.reference.operation_id)
  assertError(wrongPassword, 403, 'ADMIN_CONFIRMATION_FAILED')
  assertAuthSessionRetained(wrongPassword.response)
  assertNoCredentialMaterial(wrongPassword.text)
  await wrongPassword.context.close()

  const validTotp = totp(fixture('admin').totpSecret)
  const wrongTotpCode = String((Number(validTotp) + 1) % 1_000_000).padStart(6, '0')
  const wrongTotp = await runEffect('admin', 'suspend_account', target, 'active', 'user', {}, { totp_code: wrongTotpCode })
  deniedReferences.push(wrongTotp.reference.operation_id)
  assertError(wrongTotp, 403, 'ADMIN_CONFIRMATION_FAILED')
  assertAuthSessionRetained(wrongTotp.response)
  assertNoCredentialMaterial(wrongTotp.text)
  await wrongTotp.context.close()

  const supportPrep = await prepare('support', preparedIntent)
  assertError(supportPrep, 403, 'ADMIN_FORBIDDEN')
  assertAuthSessionRetained(supportPrep.response)
  assertNoCredentialMaterial(supportPrep.text)
  await supportPrep.context.close()

  const roleIntent = intent('change_role', target, 'active', 'user', { previous_role: 'user', new_role: 'support' })
  const ownerReference = await prepare('owner', roleIntent)
  assert.equal(ownerReference.response.status(), 200)
  deniedReferences.push(ownerReference.payload.operation_id)
  const adminRoleAttempt = await browserRequest('admin', `/api/bff/admin/users/${target.id}/role`, {
    method: 'PATCH',
    body: {
      operation_reference: ownerReference.payload,
      expected_target: roleIntent.expected_target,
      previous_role: 'user',
      new_role: 'support',
      confirmation: { password: fixture('admin').password, totp_code: totp(fixture('admin').totpSecret) },
    },
  })
  assertError(adminRoleAttempt, 403, 'ADMIN_FORBIDDEN')
  assertAuthSessionRetained(adminRoleAttempt.response)
  assertNoCredentialMaterial(adminRoleAttempt.text)
  await adminRoleAttempt.context.close()
  await ownerReference.context.close()

  const alteredReference = await prepare('admin', preparedIntent)
  assert.equal(alteredReference.response.status(), 200)
  deniedReferences.push(alteredReference.payload.operation_id)
  const alteredResult = await browserRequest('admin', `/api/bff/admin/users/${target.id}/disable`, {
    method: 'POST',
    body: {
      operation_reference: alteredReference.payload,
      expected_target: preparedIntent.expected_target,
      confirmation: { password: fixture('admin').password, totp_code: totp(fixture('admin').totpSecret) },
    },
  })
  assertError(alteredResult, 400, 'ADMIN_INVALID_REQUEST')
  assertAuthSessionRetained(alteredResult.response)
  assertNoCredentialMaterial(alteredResult.text)
  await alteredResult.context.close()
  await alteredReference.context.close()

  const hostileReference = await prepare('admin', preparedIntent)
  assert.equal(hostileReference.response.status(), 200)
  deniedReferences.push(hostileReference.payload.operation_id)
  const hostile = await browserRequest('admin', `/api/bff/admin/users/${target.id}/suspend`, {
    body: {
      operation_reference: hostileReference.payload,
      expected_target: preparedIntent.expected_target,
      confirmation: { password: fixture('admin').password, totp_code: totp(fixture('admin').totpSecret) },
    },
    headers: { Origin: 'https://attacker.invalid' },
  })
  assertError(hostile, 403, 'ADMIN_FORBIDDEN')
  assertAuthSessionRetained(hostile.response)
  assertNoCredentialMaterial(hostile.text)
  await hostile.context.close()
  await hostileReference.context.close()

  const deniedIds = deniedReferences.map(uuid).join(',')
  const denialReadback = JSON.parse(psql(`SELECT json_build_object(
    'target_status', (SELECT status FROM public.users WHERE id=${uuid(target.id)}),
    'target_audits', (SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id IN (${deniedIds}) AND target_user_id=${uuid(target.id)} AND outcome='success'),
    'consumed', (SELECT count(*) FROM public.administrative_action_proofs WHERE id IN (${deniedIds}) AND target_user_id=${uuid(target.id)} AND consumed_at IS NOT NULL)
  );`))
  assert.equal(denialReadback.target_status, 'active')
  assert.equal(Number(denialReadback.target_audits), 0)
  assert.equal(Number(denialReadback.consumed), 0)

  const retainedSession = await prepare('admin', intent('suspend_account', fixture('user')))
  assert.equal(retainedSession.response.status(), 200, 'the ordinary admin session should remain usable after confirmation denial')
  assertAuthSessionRetained(retainedSession.response)
  assertNoCredentialMaterial(retainedSession.text)
  await retainedSession.context.close()
})
