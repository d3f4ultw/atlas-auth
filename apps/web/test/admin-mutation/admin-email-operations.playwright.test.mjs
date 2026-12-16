import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync, appendFileSync, existsSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const repositoryRoot = resolve(process.cwd(), '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05b-b05-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const cookieName = 'next-auth.session-token'
const referenceRoute = '/api/bff/admin/operation-references'
const labels = ['admin', 'support', 'owner', 'recovery', 'verification', 'unavailable', 'uncertain', 'denied', 'verified', 'cooldown']
const enabledProviderSkip = process.env.B05_PHASE === 'disabled'

let fixtures
let testSecret
let browser
const issuedCookies = []

function record(value, label) {
  assert.ok(value !== null && typeof value === 'object' && !Array.isArray(value), `${label} should be an object`)
}

function fixture(label) {
  const value = fixtures?.[label]
  record(value, `the ${label} fixture`)
  for (const key of ['id', 'session', 'access', 'refresh', 'email', 'password', 'totpSecret']) {
    assert.equal(typeof value[key], 'string', `the ${label} fixture should contain ${key}`)
    assert.ok(value[key].length > 0, `the ${label} fixture ${key} should be nonempty`)
  }
  return value
}

async function sessionCookie(label, tokenOverride) {
  const actor = fixture(label)
  const token = await encode({
    secret: testSecret,
    token: {
      user: { id: actor.id, email: actor.email },
      tokens: { accessToken: tokenOverride ?? actor.access, refreshToken: actor.refresh },
    },
    maxAge: 3600,
  })
  issuedCookies.push(token)
  return token
}

async function browserRequest(label, path, { method = 'POST', body, tokenOverride } = {}) {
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
      headers: { Origin: origin, 'Content-Type': 'application/json' },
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

function totp(secretHex, now = Date.now()) {
  const key = Buffer.from(secretHex, 'hex')
  assert.ok(key.length >= 10, 'fixture TOTP material should be valid hexadecimal')
  const counter = BigInt(Math.floor(now / 1000 / 30))
  const message = Buffer.alloc(8)
  message.writeBigUInt64BE(counter)
  const digest = createHmac('sha1', key).update(message).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 1_000_000).padStart(6, '0')
}

function expectedTarget(target) {
  return {
    assigned_role: target.role ?? 'user',
    status: target.status ?? 'active',
    email_verified: target.emailVerified ?? true,
    email: target.email,
  }
}

async function prepare(actorLabel, action, targetLabel) {
  const target = fixture(targetLabel)
  return browserRequest(actorLabel, referenceRoute, { body: {
    action,
    target_user_id: target.id,
    expected_target: expectedTarget(target),
    parameters: {},
  } })
}

async function runEmailEffect(actorLabel, action, targetLabel, options = {}) {
  const prepared = await prepare(actorLabel, action, targetLabel)
  assert.equal(prepared.response.status(), 200, 'authorized actor should prepare the requested email operation')
  assert.deepEqual(Object.keys(prepared.payload ?? {}).sort(), ['expires_at', 'operation_id', 'tag'])
  const reference = prepared.payload
  await prepared.context.close()

  const actor = fixture(actorLabel)
  const target = fixture(targetLabel)
  const endpoint = action === 'send_password_recovery_email' ? 'password-recovery' : 'email-verification'
  const result = await browserRequest(actorLabel, `/api/bff/admin/users/${target.id}/${endpoint}`, {
    body: {
      operation_reference: reference,
      expected_target: expectedTarget(target),
      confirmation: { password: actor.password, totp_code: totp(actor.totpSecret) },
    },
    tokenOverride: options.tokenOverride,
  })
  return { ...result, reference, target, endpoint }
}

function psql(sql) {
  const executable = process.env.B05_PSQL
  const socket = process.env.B05_PG_SOCKET
  assert.ok(executable && socket, 'B05_PSQL and B05_PG_SOCKET must identify the task-owned PostgreSQL runtime')
  const result = spawnSync(executable, [
    '-h', socket, '-p', '38773', '-d', 'aa_b05_api', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
  ], { input: sql, encoding: 'utf8', timeout: 15_000, env: process.env })
  assert.equal(result.status, 0, 'scoped PostgreSQL readback should succeed')
  return result.stdout.trim()
}

function sqlUuid(value) {
  assert.match(value, /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i)
  return `'${value}'::uuid`
}

function committedEvidence(operationId, targetId, kind, auditAction) {
  const result = psql(`SELECT json_build_object(
    'intent_count', (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=${sqlUuid(operationId)} AND target_user_id=${sqlUuid(targetId)} AND kind='${kind}'),
    'audit_count', (SELECT count(*) FROM public.administrative_audit_events WHERE event_id=${sqlUuid(operationId)} AND target_user_id=${sqlUuid(targetId)} AND action='${auditAction}'),
    'proof_consumed_count', (SELECT count(*) FROM public.administrative_action_proofs WHERE id=${sqlUuid(operationId)} AND consumed_at IS NOT NULL),
    'proof_fresh_count', (SELECT count(*) FROM public.administrative_action_proofs WHERE id=${sqlUuid(operationId)} AND consumed_at IS NULL)
  );`)
  return JSON.parse(result)
}

function targetEvidence(targetId) {
  return JSON.parse(psql(`SELECT json_build_object(
    'intent_count', (SELECT count(*) FROM public.administrative_email_intents WHERE target_user_id=${sqlUuid(targetId)}),
    'audit_count', (SELECT count(*) FROM public.administrative_audit_events WHERE target_user_id=${sqlUuid(targetId)} AND action IN ('password_recovery_requested','email_verification_requested')),
    'proof_count', (SELECT count(*) FROM public.administrative_action_proofs WHERE target_user_id=${sqlUuid(targetId)})
  );`))
}

function events(path) {
  assert.ok(path && existsSync(path), 'task-owned SMTP/proxy event file should exist')
  return readFileSync(path, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line))
}

async function waitForEvents(path, predicate, expectedCount, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const matches = events(path).filter(predicate)
    if (matches.length >= expectedCount) return matches
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  return events(path).filter(predicate)
}

function errorCode(result) {
  return result.payload?.statusMessage ?? result.payload?.error?.code ?? result.payload?.code
}

function assertNoCredentialMaterial(text) {
  assert.ok(!text.includes(testSecret), 'response must not expose the Auth.js signing secret')
  for (const value of issuedCookies) assert.ok(!text.includes(value), 'response must not expose an Auth.js cookie')
  for (const actor of Object.values(fixtures)) {
    for (const key of ['access', 'refresh', 'password', 'totpSecret', 'expiredAccess', 'proof', 'tag']) {
      if (typeof actor[key] === 'string') assert.ok(!text.includes(actor[key]), `response must not expose ${key}`)
    }
  }
}

function assertDurableAcceptance(result) {
  assert.equal(result.response.status(), 202, errorCode(result))
  assert.deepEqual(result.payload, {
    operation_id: result.reference.operation_id,
    acceptance: 'durable',
    dispatch_state: 'pending',
  })
  assertNoCredentialMaterial(result.text)
  assert.ok(!result.text.includes(result.reference.tag), 'receipt must not expose the preparation tag')
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  testSecret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(testSecret.length > 0, 'task-owned Web signing key should be available')
  for (const label of labels) fixture(label)
  browser = await chromium.launch({
    headless: true,
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium',
  })
})

after(async () => {
  if (browser) await browser.close()
  fixtures = undefined
  testSecret = undefined
  issuedCookies.length = 0
})

test('real Chromium accepts durable C14 and C15 operations once and the private SMTP sink receives each message', { skip: enabledProviderSkip }, async () => {
  const smtpEvents = process.env.B05_SMTP_EVENTS
  assert.ok(smtpEvents, 'B05_SMTP_EVENTS must identify the private task-owned SMTP metadata sink')
  const beforeEvents = events(smtpEvents)
  const recovery = await runEmailEffect('admin', 'send_password_recovery_email', 'recovery', {
    tokenOverride: fixture('admin').expiredAccess,
  })
  assertDurableAcceptance(recovery)
  assert.ok(recovery.response.headersArray().some(
    header => header.name.toLowerCase() === 'set-cookie' && header.value.includes(cookieName),
  ), 'expired access should refresh the same application session')
  assert.deepEqual(committedEvidence(recovery.reference.operation_id, recovery.target.id, 'password_recovery', 'password_recovery_requested'), {
    intent_count: 1, audit_count: 1, proof_consumed_count: 1, proof_fresh_count: 0,
  })
  const verification = await runEmailEffect('support', 'resend_email_verification', 'verification')
  assertDurableAcceptance(verification)
  assert.deepEqual(committedEvidence(verification.reference.operation_id, verification.target.id, 'email_verification', 'email_verification_requested'), {
    intent_count: 1, audit_count: 1, proof_consumed_count: 1, proof_fresh_count: 0,
  })
  const deliveredRecovery = await waitForEvents(smtpEvents, event => event.recipient === fixture('recovery').email && event.kind === 'recovery', 1)
  const deliveredVerification = await waitForEvents(smtpEvents, event => event.recipient === fixture('verification').email && event.kind === 'verification', 1)
  assert.equal(deliveredRecovery.length, 1, 'exactly one recovery SMTP submission should be observed')
  assert.equal(deliveredVerification.length, 1, 'exactly one verification SMTP submission should be observed')
  assert.equal(events(smtpEvents).filter(event => event.recipient === fixture('recovery').email && event.kind === 'recovery').length - beforeEvents.filter(event => event.recipient === fixture('recovery').email && event.kind === 'recovery').length, 1)
  assert.equal(events(smtpEvents).filter(event => event.recipient === fixture('verification').email && event.kind === 'verification').length - beforeEvents.filter(event => event.recipient === fixture('verification').email && event.kind === 'verification').length, 1)
  await recovery.context.close()
  await verification.context.close()
})

test('verified targets are denied for C15 without durable effect or SMTP submission', { skip: enabledProviderSkip }, async () => {
  const smtpEvents = process.env.B05_SMTP_EVENTS
  assert.ok(smtpEvents, 'B05_SMTP_EVENTS must identify the private task-owned SMTP metadata sink')
  const beforeEvents = events(smtpEvents).length
  const target = fixture('verified')
  const beforeDb = targetEvidence(target.id)
  const result = await prepare('admin', 'resend_email_verification', 'verified')
  assert.equal(result.response.status(), 422)
  assert.equal(errorCode(result), 'ADMIN_TARGET_INELIGIBLE')
  assert.deepEqual(targetEvidence(target.id), beforeDb)
  assert.equal(events(smtpEvents).length, beforeEvents)
  assertNoCredentialMaterial(result.text)
  await result.context.close()
})

test('disabled email worker rejects C14 and C15 preparation without creating proof, intent, audit, or SMTP effects', { skip: process.env.B05_PHASE !== 'disabled' }, async () => {
  const smtpEvents = process.env.B05_SMTP_EVENTS
  assert.ok(smtpEvents, 'B05_SMTP_EVENTS must identify the private task-owned SMTP metadata sink')
  const beforeEvents = events(smtpEvents).length
  const recovery = fixture('unavailable')
  const verification = fixture('verification')
  const beforeRecovery = targetEvidence(recovery.id)
  const beforeVerification = targetEvidence(verification.id)
  for (const [action, label, initial] of [
    ['send_password_recovery_email', 'unavailable', beforeRecovery],
    ['resend_email_verification', 'verification', beforeVerification],
  ]) {
    const result = await prepare('admin', action, label)
    assert.equal(result.response.status(), 503)
    assert.equal(errorCode(result), 'ADMIN_OPERATION_UNAVAILABLE')
    assertNoCredentialMaterial(result.text)
    await result.context.close()
    assert.deepEqual(targetEvidence(fixture(label).id), initial)
  }
  const context = await browserRequest('admin', '/api/bff/admin/context', { method: 'GET' })
  try {
    assert.equal(context.response.status(), 200, 'provider unavailability must preserve ordinary session access')
  } finally {
    await context.context.close()
  }
  assert.equal(events(smtpEvents).length, beforeEvents, 'disabled worker should not submit SMTP mail')
})

test('a prompt duplicate C14 request receives the shared cooldown without consuming its fresh proof', { skip: enabledProviderSkip }, async () => {
  const target = fixture('cooldown')
  const smtpEvents = process.env.B05_SMTP_EVENTS
  assert.ok(smtpEvents, 'B05_SMTP_EVENTS must identify the private task-owned SMTP metadata sink')
  const beforeSmtp = events(smtpEvents).filter(event => event.recipient === target.email && event.kind === 'recovery').length
  const initial = await runEmailEffect('admin', 'send_password_recovery_email', 'cooldown')
  assertDurableAcceptance(initial)
  assert.deepEqual(committedEvidence(initial.reference.operation_id, target.id, 'password_recovery', 'password_recovery_requested'), {
    intent_count: 1, audit_count: 1, proof_consumed_count: 1, proof_fresh_count: 0,
  })
  const initialDelivery = await waitForEvents(smtpEvents, event => event.recipient === target.email && event.kind === 'recovery', beforeSmtp + 1)
  assert.equal(initialDelivery.length - beforeSmtp, 1, 'isolated initial request should submit one recovery message')
  await initial.context.close()

  const repeated = await runEmailEffect('admin', 'send_password_recovery_email', 'cooldown')
  assert.equal(repeated.response.status(), 429)
  assert.equal(errorCode(repeated), 'ADMIN_RATE_LIMITED')
  assert.deepEqual(committedEvidence(repeated.reference.operation_id, target.id, 'password_recovery', 'password_recovery_requested'), {
    intent_count: 0, audit_count: 0, proof_consumed_count: 0, proof_fresh_count: 1,
  })
  assertNoCredentialMaterial(repeated.text)
  assert.equal(events(smtpEvents).filter(event => event.recipient === target.email && event.kind === 'recovery').length - beforeSmtp, 1, 'cooldown retry must not submit another message')
  await repeated.context.close()
})

test('Support preparation cannot target the seeded Owner account', { skip: enabledProviderSkip }, async () => {
  const owner = fixture('owner')
  const beforeDb = targetEvidence(owner.id)
  const smtpEvents = process.env.B05_SMTP_EVENTS
  assert.ok(smtpEvents, 'B05_SMTP_EVENTS must identify the private task-owned SMTP metadata sink')
  const beforeEvents = events(smtpEvents).length
  const result = await browserRequest('support', referenceRoute, { body: {
    action: 'send_password_recovery_email',
    target_user_id: owner.id,
    expected_target: { assigned_role: 'user', status: owner.status ?? 'active', email_verified: owner.emailVerified ?? true, email: owner.email },
    parameters: {},
  } })
  assert.equal(result.response.status(), 404)
  assert.equal(errorCode(result), 'ADMIN_TARGET_NOT_FOUND')
  assertNoCredentialMaterial(result.text)
  assert.deepEqual(targetEvidence(owner.id), beforeDb)
  assert.equal(events(smtpEvents).length, beforeEvents)
  await result.context.close()
})

test('post-commit response loss stays uncertain and does not repeat the email effect', { skip: enabledProviderSkip }, async () => {
  const dropFile = process.env.B05_DROP_FILE
  const proxyEvents = process.env.B05_PROXY_EVENTS
  const smtpEvents = process.env.B05_SMTP_EVENTS
  assert.ok(dropFile && proxyEvents && smtpEvents, 'task-owned response-drop, proxy-event, and SMTP-event paths are required')
  appendFileSync(dropFile, '1')
  const beforeProxy = events(proxyEvents).length
  const target = fixture('uncertain')
  const isUncertaintyMail = event => event.recipient === target.email && event.kind === 'recovery'
  const beforeSmtp = events(smtpEvents).filter(isUncertaintyMail).length
  const result = await runEmailEffect('admin', 'send_password_recovery_email', 'uncertain')
  assert.equal(result.response.status(), 503)
  assert.equal(errorCode(result), 'ADMIN_OUTCOME_UNKNOWN')
  assert.equal(result.payload?.operation_id, result.reference.operation_id)
  assert.deepEqual(committedEvidence(result.reference.operation_id, result.target.id, 'password_recovery', 'password_recovery_requested'), {
    intent_count: 1, audit_count: 1, proof_consumed_count: 1, proof_fresh_count: 0,
  })
  const proxy = events(proxyEvents).slice(beforeProxy)
  assert.equal(proxy.length, 1)
  assert.equal(proxy.filter(event => event.kind === 'recovery' && event.dropped === true && event.status === 202).length, 1)
  const uncertaintyMail = await waitForEvents(smtpEvents, isUncertaintyMail, beforeSmtp + 1)
  assert.equal(uncertaintyMail.length - beforeSmtp, 1)
  assertNoCredentialMaterial(result.text)
  await result.context.close()
})
