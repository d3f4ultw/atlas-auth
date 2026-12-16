import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync, existsSync, unlinkSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const repositoryRoot = resolve(process.cwd(), '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05b-b06-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const cookieName = 'next-auth.session-token'

let fixtures
let testSecret
let browser
let committedOperationId
const issuedCookies = []

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(value && typeof value === 'object', `fixture ${label} should exist`)
  for (const key of ['id', 'session', 'access', 'refresh', 'email', 'password', 'totpSecret']) {
    assert.equal(typeof value[key], 'string', `${label}.${key} should be a string`)
    assert.ok(value[key].length > 0, `${label}.${key} should be nonempty`)
  }
  return value
}

async function signedCookie(label, tokenOverride) {
  const actor = fixture(label)
  const value = await encode({
    secret: testSecret,
    token: {
      user: { id: actor.id, email: actor.email },
      tokens: { accessToken: tokenOverride ?? actor.access, refreshToken: actor.refresh },
    },
    maxAge: 3600,
  })
  issuedCookies.push(value)
  return value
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

function events(path) {
  assert.ok(path && existsSync(path), 'task-owned B06 event file should exist')
  return readFileSync(path, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line))
}

async function waitFor(predicate, timeoutMs = 20_000, message = 'timed out waiting for B06 browser state') {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const value = await predicate()
    if (value) return value
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  assert.fail(message)
}

function parseOutput(value) {
  return JSON.parse(value || 'null')
}

function operationStorage(page) {
  return page.evaluate(() => Object.fromEntries(Object.entries(sessionStorage)
    .filter(([key]) => key !== 'vue-router:scroll')))
}

function pendingRecord(operationId, continuity) {
  return JSON.stringify({ operation_id: operationId, session_continuity: continuity })
}

async function authContinuity(context, label) {
  const response = await context.request.get(`${origin}/api/auth/session`)
  assert.equal(response.status(), 200)
  const session = await response.json()
  assert.equal(session.user?.id, fixture(label).id)
  assert.match(session.adminSessionContinuity ?? '', /^[A-Za-z0-9_-]{43}$/)
  return session.adminSessionContinuity
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  testSecret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(testSecret.length > 0, 'task-owned Web signing key should be available')
  for (const label of ['admin', 'roleTarget', 'otherTarget']) fixture(label)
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

test('real Chromium reconciles a committed role change after response loss and reload without replay', async () => {
  const proxyPath = process.env.B06_PROXY_EVENTS
  assert.ok(proxyPath, 'B06_PROXY_EVENTS must identify task-owned sanitized proxy metadata')
  const target = fixture('roleTarget')
  const unrelated = fixture('otherTarget')
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await signedCookie('owner'),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const page = await context.newPage()
    const url = new URL('/admin/b06-recovery', origin)
    url.searchParams.set('target', target.id)
    url.searchParams.set('unrelated', unrelated.id)
    await page.goto(url.href)
    await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
    await waitFor(async () => {
      const data = parseOutput(await page.locator('#target-user').textContent())
      return data?.assigned_role === 'user'
    })
    const unrelatedBefore = parseOutput(await page.locator('#unrelated-user').textContent())
    assert.equal(unrelatedBefore?.assigned_role, 'user')

    await page.locator('#password').fill(fixture('owner').password)
    await page.locator('#totp').fill(totp(fixture('owner').totpSecret))
    const eventBaseline = events(proxyPath)
    const dropFile = process.env.B06_DROP_FILE
    assert.ok(dropFile, 'B06_DROP_FILE must identify the task-owned one-shot response-drop marker')
    writeFileSync(dropFile, 'drop-after-commit\n', { flag: 'wx', mode: 0o600 })
    await page.locator('#submit-role-change').click()
    const pending = page.locator('#pending')
    await waitFor(async () => {
      assert.equal(await page.locator('#failure').textContent(), '', 'mutation preparation and confirmation must succeed')
      return (await pending.getAttribute('data-phase')) === 'unresolved'
    })
    const operationId = await pending.getAttribute('data-operation-id')
    assert.match(operationId ?? '', /^[0-9a-f-]{36}$/i)
    committedOperationId = operationId ?? undefined
    assert.equal(parseOutput(await page.locator('#target-user').textContent())?.assigned_role, 'user',
      'the cached account view remains stale while the mutation outcome is unresolved')

    const browserStorage = await operationStorage(page)
    const marker = await authContinuity(context, 'owner')
    assert.deepEqual(browserStorage, { 'admin-pending-operation': pendingRecord(operationId, marker) },
      'only the UUID and opaque session continuity should survive reload')
    const beforeReloadStorage = await page.evaluate(() => `${JSON.stringify(sessionStorage)} ${JSON.stringify(localStorage)} ${document.documentElement.outerHTML}`)
    const owner = fixture('owner')
    for (const material of [testSecret, owner.password, owner.totpSecret, owner.session, owner.access, owner.refresh]) {
      assert.ok(!beforeReloadStorage.includes(material), 'credentials and signing material must not appear in browser storage or rendered HTML')
    }

    await page.reload()
    await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
    await waitFor(async () => {
      const status = parseOutput(await page.locator('#last-status').textContent())
      const account = parseOutput(await page.locator('#target-user').textContent())
      return status?.outcome === 'committed' && account?.assigned_role === 'support'
    })
    assert.equal(await pending.getAttribute('data-operation-id'), '', 'confirmed reconciliation should clear the pending UUID')
    assert.deepEqual(parseOutput(await page.locator('#unrelated-user').textContent()), unrelatedBefore,
      'reload recovery should preserve unrelated account data')
    assert.deepEqual(await operationStorage(page), {},
      'confirmed reconciliation should clear the pending UUID')

    const status = parseOutput(await page.locator('#last-status').textContent())
    assert.equal(status.operation_id, operationId)
    assert.equal(status.outcome, 'committed')
    const newEvents = events(proxyPath).slice(eventBaseline.length)
    assert.equal(newEvents.filter(event => event.kind === 'effect').length, 1, 'the effect must be dispatched exactly once')
    assert.ok(newEvents.some(event => event.kind === 'c08' && event.status === 200), 'browser reload should perform an authoritative C08 read')
    assert.ok(newEvents.every(event => !Object.hasOwn(event, 'body') && !Object.hasOwn(event, 'headers')),
      'proxy metadata must not retain request bodies or credential-bearing headers')
    const finalHtml = await page.locator('html').innerHTML()
    for (const material of [testSecret, fixture('owner').password, fixture('owner').totpSecret]) {
      assert.ok(!finalHtml.includes(material), 'credentials and signing material must not appear in rendered HTML')
    }
  } finally {
    const dropFile = process.env.B06_DROP_FILE
    if (dropFile && existsSync(dropFile)) unlinkSync(dropFile)
    await context.close()
  }
})

test('a different session for the same actor receives unknown for the committed operation', async () => {
  assert.ok(committedOperationId, 'the preceding browser scenario should establish a committed operation')
  assert.equal(fixture('alternate').id, fixture('owner').id, 'alternate fixture should represent the same actor')
  assert.notEqual(fixture('alternate').session, fixture('owner').session, 'alternate fixture should represent a different Rust session')
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await signedCookie('alternate'),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const response = await context.request.get(`${origin}/api/bff/admin/operations/${committedOperationId}`)
    assert.equal(response.status(), 200)
    assert.match(response.headers()['cache-control'] ?? '', /private.*no-store/)
    const result = await response.json()
    assert.deepEqual(result, { operation_id: committedOperationId, outcome: 'unknown' },
      'C08 must not disclose another exact session outcome')
  } finally {
    await context.close()
  }
})

test('malformed C08 operation identifiers are rejected with private no-store responses', async () => {
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await signedCookie('admin'),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const response = await context.request.get(`${origin}/api/bff/admin/operations/not-a-uuid`)
    assert.equal(response.status(), 400)
    assert.match(response.headers()['cache-control'] ?? '', /private.*no-store/)
    const result = await response.json()
    assert.equal(result.statusMessage, 'ADMIN_INVALID_REQUEST')
  } finally {
    await context.close()
  }
})

test('a prepared-only operation remains unknown without creating a mutation effect', async () => {
  const proxyPath = process.env.B06_PROXY_EVENTS
  assert.ok(proxyPath, 'B06_PROXY_EVENTS must identify task-owned sanitized proxy metadata')
  const target = fixture('recovery')
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await signedCookie('admin'),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const baseline = events(proxyPath)
    const response = await context.request.post(`${origin}/api/bff/admin/operation-references`, {
      headers: { Origin: origin, 'Content-Type': 'application/json' },
      data: {
        action: 'send_password_recovery_email',
        target_user_id: target.id,
        expected_target: {
          assigned_role: target.role ?? 'user',
          status: target.status ?? 'active',
          email_verified: target.emailVerified ?? true,
          email: target.email,
        },
        parameters: {},
      },
    })
    assert.equal(response.status(), 200)
    const reference = await response.json()
    const statusResponse = await context.request.get(`${origin}/api/bff/admin/operations/${reference.operation_id}`)
    assert.equal(statusResponse.status(), 200)
    assert.match(statusResponse.headers()['cache-control'] ?? '', /private.*no-store/)
    assert.deepEqual(await statusResponse.json(), { operation_id: reference.operation_id, outcome: 'unknown' })
    const additions = events(proxyPath).slice(baseline.length)
    assert.equal(additions.filter(event => event.kind === 'effect').length, 0,
      'preparation alone must not dispatch a mutation')
  } finally {
    await context.close()
  }
})

test('an acknowledged role change immediately invalidates only its target account view', async () => {
  const proxyPath = process.env.B06_PROXY_EVENTS
  assert.ok(proxyPath, 'B06_PROXY_EVENTS must identify task-owned sanitized proxy metadata')
  const target = fixture('confirmedTarget')
  const unrelated = fixture('otherTarget')
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await signedCookie('owner'),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const page = await context.newPage()
    const url = new URL('/admin/b06-recovery', origin)
    url.searchParams.set('target', target.id)
    url.searchParams.set('unrelated', unrelated.id)
    await page.goto(url.href)
    await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
    await waitFor(async () => parseOutput(await page.locator('#target-user').textContent())?.assigned_role === 'user')
    const unrelatedBefore = parseOutput(await page.locator('#unrelated-user').textContent())
    assert.equal(unrelatedBefore?.assigned_role, 'user')
    const baseline = events(proxyPath)

    await page.locator('#password').fill(fixture('owner').password)
    await page.locator('#totp').fill(totp(fixture('owner').totpSecret))
    await page.locator('#submit-role-change').click()
    await waitFor(async () => {
      assert.equal(await page.locator('#failure').textContent(), '', 'acknowledged mutation must succeed')
      return parseOutput(await page.locator('#target-user').textContent())?.assigned_role === 'support'
    })
    assert.equal(await page.locator('#pending').getAttribute('data-phase'), '')
    assert.deepEqual(parseOutput(await page.locator('#unrelated-user').textContent()), unrelatedBefore,
      'a confirmed impact should leave an unrelated account resource unchanged')
    assert.deepEqual(await operationStorage(page), {},
      'confirmed mutation should clear the pending UUID')
    const changes = events(proxyPath).slice(baseline.length)
    assert.equal(changes.filter(event => event.kind === 'effect').length, 1,
      'the acknowledged action should dispatch exactly once')
    const status = parseOutput(await page.locator('#last-status').textContent())
    assert.equal(status?.outcome, 'committed')
  } finally {
    await context.close()
  }
})

test('C14 acceptance reconciles to submitted mail status after asynchronous dispatch', async () => {
  const actor = fixture('admin')
  const target = fixture('recovery')
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await signedCookie('admin'),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const referenceResponse = await context.request.post(`${origin}/api/bff/admin/operation-references`, {
      headers: { Origin: origin, 'Content-Type': 'application/json' },
      data: {
        action: 'send_password_recovery_email',
        target_user_id: target.id,
        expected_target: {
          assigned_role: target.role ?? 'user',
          status: target.status ?? 'active',
          email_verified: target.emailVerified ?? true,
          email: target.email,
        },
        parameters: {},
      },
    })
    assert.equal(referenceResponse.status(), 200)
    const reference = await referenceResponse.json()
    assert.match(reference.operation_id, /^[0-9a-f-]{36}$/i)

    const effectResponse = await context.request.post(`${origin}/api/bff/admin/users/${target.id}/password-recovery`, {
      headers: { Origin: origin, 'Content-Type': 'application/json' },
      data: {
        operation_reference: reference,
        expected_target: {
          assigned_role: target.role ?? 'user',
          status: target.status ?? 'active',
          email_verified: target.emailVerified ?? true,
          email: target.email,
        },
        confirmation: { password: actor.password, totp_code: totp(actor.totpSecret) },
      },
    })
    assert.equal(effectResponse.status(), 202)
    assert.deepEqual(await effectResponse.json(), {
      operation_id: reference.operation_id,
      acceptance: 'durable',
      dispatch_state: 'pending',
    })

    let status
    await waitFor(async () => {
      const result = await context.request.get(`${origin}/api/bff/admin/operations/${reference.operation_id}`)
      assert.equal(result.status(), 200)
      status = await result.json()
      return status.dispatch_state === 'submitted'
    })
    assert.deepEqual(status, {
      operation_id: reference.operation_id,
      outcome: 'committed',
      dispatch_state: 'submitted',
    })
    const responseText = `${await effectResponse.text()} ${JSON.stringify(status)}`
    assert.ok(!responseText.includes(actor.password))
    assert.ok(!responseText.includes(actor.totpSecret))
    assert.ok(!responseText.includes(reference.tag))
    const mailEvents = events(process.env.B06_SMTP_EVENTS)
    assert.equal(mailEvents.filter(event => event.kind === 'recovery' && event.recipient === target.email).length, 1)
  } finally {
    await context.close()
  }
})

test('C08 preserves exact-session outcome reconciliation through access-token refresh', async () => {
  assert.ok(committedOperationId, 'the dropped-response case should provide a committed operation ID')
  const actor = fixture('owner')
  assert.equal(typeof actor.expiredAccess, 'string', 'owner fixture should include an expired access token')
  const context = await browser.newContext()
  try {
    await context.addCookies([{
      name: cookieName,
      value: await signedCookie('owner', actor.expiredAccess),
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    const response = await context.request.get(`${origin}/api/bff/admin/operations/${committedOperationId}`)
    assert.equal(response.status(), 200)
    assert.deepEqual(await response.json(), { operation_id: committedOperationId, outcome: 'committed' })
    assert.ok(response.headersArray().some(
      header => header.name.toLowerCase() === 'set-cookie' && header.value.includes(cookieName),
    ), 'the BFF should refresh access while preserving the application session')
    const contextRead = await context.request.get(`${origin}/api/bff/admin/context`)
    assert.equal(contextRead.status(), 200, 'the refreshed session should retain ordinary admin context')
  } finally {
    await context.close()
  }
})

test('a live tab preserves pending work through renewal and clears it on same-account session replacement', { timeout: 60_000 }, async () => {
  const proxyPath = process.env.B06_PROXY_EVENTS
  const baselineEffects = events(proxyPath).filter(event => event.kind === 'effect').length
  const actor = fixture('alternate')
  const replacement = fixture('owner')
  const target = fixture('otherTarget')
  assert.equal(actor.id, replacement.id)
  assert.notEqual(actor.session, replacement.session)
  const context = await browser.newContext()
  async function installCookie(label, access) {
    await context.addCookies([{
      name: cookieName, value: await signedCookie(label, access), url: origin, httpOnly: true, sameSite: 'Lax',
    }])
  }
  async function readSession() {
    const response = await context.request.get(`${origin}/api/auth/session`)
    assert.equal(response.status(), 200)
    const session = await response.json()
    assert.equal(session.user?.id, actor.id)
    assert.match(session.adminSessionContinuity ?? '', /^[A-Za-z0-9_-]{43}$/)
    const privateMaterial = [actor, replacement].flatMap(value => [value.session, value.access, value.refresh])
    for (const material of privateMaterial) {
      assert.ok(!JSON.stringify(session).includes(material), 'the session response must omit raw credentials and session IDs')
    }
    return session.adminSessionContinuity
  }
  try {
    await installCookie('alternate')
    const continuity = await readSession()
    const preparation = await context.request.post(`${origin}/api/bff/admin/operation-references`, {
      headers: { Origin: origin },
      data: {
        action: 'change_role',
        target_user_id: target.id,
        expected_target: {
          assigned_role: target.role, status: target.status, email_verified: target.emailVerified, email: target.email,
        },
        parameters: { previous_role: 'user', new_role: 'support' },
      },
    })
    assert.equal(preparation.status(), 200)
    const { operation_id: operationId } = await preparation.json()
    const page = await context.newPage()
    const url = new URL('/admin/b06-recovery', origin)
    url.searchParams.set('target', target.id)
    url.searchParams.set('unrelated', target.id)
    await page.goto(url.href)
    await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
    const record = pendingRecord(operationId, continuity)
    await page.evaluate(value => sessionStorage.setItem('admin-pending-operation', value), record)
    await page.reload()
    const refresh = page.locator('#refresh-auth')
    const pending = page.locator('#pending')
    await waitFor(async () => (await pending.getAttribute('data-phase')) === 'unresolved'
      && parseOutput(await page.locator('#last-status').textContent())?.outcome === 'unknown')

    await installCookie('alternate', actor.expiredAccess)
    const statusUrl = `${origin}/api/bff/admin/operations/${operationId}`
    const renewed = await context.request.get(statusUrl)
    assert.equal(renewed.status(), 200)
    assert.deepEqual(await renewed.json(), { operation_id: operationId, outcome: 'unknown' })
    assert.ok(renewed.headersArray().some(header => header.name.toLowerCase() === 'set-cookie'
      && header.value.includes(cookieName)), 'Rust token rotation should reseal the browser cookie')
    assert.ok(await readSession() === continuity, 'same-session renewal should preserve continuity')
    await refresh.click()
    await waitFor(async () => (await refresh.getAttribute('data-refresh-count')) === '1')
    assert.deepEqual(await operationStorage(page), { 'admin-pending-operation': record })

    await installCookie('owner')
    assert.ok(await readSession() !== continuity, 'replacement session should have distinct continuity')
    const readmission = page.waitForResponse(response => new URL(response.url()).pathname === '/api/bff/admin/context'
      && response.request().method() === 'GET')
    await refresh.click()
    assert.equal((await readmission).status(), 200)
    await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
    assert.equal(await pending.getAttribute('data-phase'), '')
    assert.deepEqual(await operationStorage(page), {})
    const replaced = await context.request.get(statusUrl)
    assert.equal(replaced.status(), 200)
    assert.deepEqual(await replaced.json(), { operation_id: operationId, outcome: 'unknown' })
    await waitFor(async () => parseOutput(await page.locator('#target-user').textContent())?.assigned_role === 'user',
      20_000, 'the replacement session should reload the active account after admission')
    assert.equal(events(proxyPath).filter(event => event.kind === 'effect').length, baselineEffects)
  } finally {
    await context.close()
  }
})

async function openPendingRoleChange(t, label, targetLabel) {
  const actor = fixture(label)
  const target = fixture(targetLabel)
  const unrelated = fixture('otherTarget')
  const proxyPath = process.env.B06_PROXY_EVENTS
  const dropFile = process.env.B06_DROP_FILE
  assert.ok(proxyPath && dropFile, 'the isolated response-drop fixture must be configured')
  const baseline = events(proxyPath).length
  const context = await browser.newContext()
  t.after(async () => {
    if (existsSync(dropFile)) unlinkSync(dropFile)
    await context.close()
  })
  const installCookie = async label => context.addCookies([{
    name: cookieName, value: await signedCookie(label), url: origin, httpOnly: true, sameSite: 'Lax',
  }])
  await installCookie(label)
  const marker = await authContinuity(context, label)
  const page = await context.newPage()
  const url = new URL('/admin/b06-recovery', origin)
  url.searchParams.set('target', target.id)
  url.searchParams.set('unrelated', unrelated.id)
  await page.goto(url.href)
  await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
  await waitFor(async () => parseOutput(await page.locator('#target-user').textContent())?.assigned_role === 'user')
  await page.locator('#password').fill(actor.password)
  await page.locator('#totp').fill(totp(actor.totpSecret))
  writeFileSync(dropFile, 'drop-after-commit\n', { flag: 'wx', mode: 0o600 })
  await page.locator('#submit-role-change').click()
  const pending = page.locator('#pending')
  await waitFor(async () => (await pending.getAttribute('data-phase')) === 'unresolved')
  const operationId = await pending.getAttribute('data-operation-id')
  assert.match(operationId ?? '', /^[0-9a-f-]{36}$/)
  assert.deepEqual(await operationStorage(page), { 'admin-pending-operation': pendingRecord(operationId, marker) })
  const effectEvents = () => events(proxyPath).slice(baseline).filter(event => event.kind === 'effect')
  const [effect] = effectEvents()
  assert.equal(effectEvents().length, 1)
  assert.equal(effect?.operation_id, operationId)
  assert.equal(effect?.status, 200)
  assert.equal(effect?.dropped, true)
  return { context, page, pending, operationId, marker, installCookie, effectEvents, unrelated }
}

test('live replacement revalidates admission and active reads without publishing an obsolete response', { timeout: 60_000 }, async (t) => {
  const { context, page, pending, operationId, marker, installCookie, effectEvents, unrelated }
    = await openPendingRoleChange(t, 'owner', 'replacementTarget')
  assert.equal(parseOutput(await page.locator('#target-user').textContent())?.assigned_role, 'user')
  const { promise: admissionGate, resolve: releaseAdmission } = Promise.withResolvers()
  const { promise: oldReadGate, resolve: releaseOldRead } = Promise.withResolvers()
  let admissionRequests = 0
  let unrelatedRequests = 0
  let oldReadStatus
  let oldRequest
  const reconciliationReads = []
  const unrelatedPath = `/api/bff/admin/users/${unrelated.id}`
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (path.startsWith('/api/bff/admin/operations/')) reconciliationReads.push(path)
  })
  await page.route(`**${unrelatedPath}`, async (route) => {
    unrelatedRequests++
    if (unrelatedRequests !== 1) return route.continue()
    oldRequest = route.request()
    const oldResponse = await route.fetch()
    oldReadStatus = oldResponse.status()
    await oldReadGate
    try {
      await route.fulfill({ response: oldResponse })
    } catch (error) {
      if (!oldRequest.failure()) throw error
    }
  })
  await page.route('**/api/bff/admin/context', async (route) => {
    admissionRequests++
    await admissionGate
    await route.continue()
  })
  try {
    await page.locator('#refresh-unrelated').click()
    await waitFor(() => oldReadStatus === 200, 20_000, 'the old session should authorize the held read')
    await installCookie('alternate')
    assert.notEqual(await authContinuity(context, 'alternate'), marker)
    await page.locator('#refresh-auth').click()
    await waitFor(() => admissionRequests === 1, 20_000, 'the replacement should request fresh C01 admission')
    await page.waitForSelector('#b06-recovery-probe', { state: 'detached' })
    assert.equal(await page.locator('#target-user').count(), 0)
    assert.equal(await page.locator('#unrelated-user').count(), 0)
    assert.equal(unrelatedRequests, 1, 'private reads must wait for new admission')
    assert.deepEqual(await operationStorage(page), {})

    releaseAdmission()
    await waitFor(async () => parseOutput(await page.locator('#target-user').textContent())?.assigned_role === 'support'
      && parseOutput(await page.locator('#unrelated-user').textContent())?.assigned_role === 'user',
    20_000, 'both mounted reads should refresh after C01')
    releaseOldRead()
    await waitFor(() => oldRequest?.failure(), 20_000, 'the previous in-flight read should be aborted')
    assert.equal(await pending.getAttribute('data-phase'), '')
    assert.equal(admissionRequests, 1)
    assert.equal(unrelatedRequests, 2, 'the mounted unrelated owner should refresh once for the new session')
    assert.equal(await page.locator('#b06-recovery-probe').getAttribute('data-actor'), fixture('alternate').id)
    assert.equal(parseOutput(await page.locator('#last-status').textContent()), null)
    assert.ok(!reconciliationReads.includes(`/api/bff/admin/operations/${operationId}`))
    assert.equal(effectEvents().length, 1)
    await authContinuity(context, 'alternate')
  } finally {
    releaseAdmission()
    releaseOldRead()
    await page.unrouteAll({ behavior: 'ignoreErrors' })
  }
})

test('replacement before page initialization never inherits or reconciles the old pending lock', { timeout: 60_000 }, async (t) => {
  const { context, page, pending, operationId, marker, installCookie, effectEvents }
    = await openPendingRoleChange(t, 'owner', 'reloadReplacementTarget')
  const c08Path = `/api/bff/admin/operations/${operationId}`
  const reconciliationReads = []
  page.on('request', (request) => {
    if (new URL(request.url()).pathname === c08Path) reconciliationReads.push(request)
  })
  await installCookie('alternate')
  assert.notEqual(await authContinuity(context, 'alternate'), marker)
  await page.reload()
  await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
  await waitFor(async () => Object.keys(await operationStorage(page)).length === 0)
  assert.equal(await pending.getAttribute('data-phase'), '')
  assert.equal(parseOutput(await page.locator('#last-status').textContent()), null)
  assert.equal(parseOutput(await page.locator('#target-user').textContent())?.assigned_role, 'support')
  await page.locator('#reconcile').click()
  assert.equal(effectEvents().length, 1)
  const status = await context.request.get(origin + c08Path)
  assert.equal(status.status(), 200)
  assert.deepEqual(await status.json(), { operation_id: operationId, outcome: 'unknown' })
  assert.deepEqual(reconciliationReads, [])
})

for (const administrator of [true, false]) {
  const scope = administrator ? 'administrative' : 'ordinary authenticated'
  test(`account replacement isolates the profile on an ${scope} page`, { timeout: 60_000 }, async (t) => {
    const previous = fixture('owner')
    const replacement = fixture('admin')
    assert.notEqual(previous.id, replacement.id)
    const context = await browser.newContext()
    t.after(() => context.close())
    const installCookie = async label => context.addCookies([{
      name: cookieName, value: await signedCookie(label), url: origin, httpOnly: true, sameSite: 'Lax',
    }])
    await installCookie('owner')
    const page = await context.newPage()
    const url = new URL(administrator ? '/admin/b06-recovery' : '/b06-account-probe', origin)
    if (administrator) {
      url.searchParams.set('target', fixture('otherTarget').id)
      url.searchParams.set('unrelated', fixture('confirmedTarget').id)
    }
    await page.goto(url.href)
    const probeId = administrator ? 'b06-recovery-probe' : 'b06-account-probe'
    await page.waitForSelector(`#${probeId}[data-mounted="true"]`)
    const name = page.locator('#profile-name')
    await waitFor(async () => (await name.textContent()) === previous.profile)
    const waitForDocument = () => page.waitForResponse(response => new URL(response.url()).pathname === url.pathname
      && response.request().isNavigationRequest())
    if (!administrator) {
      await installCookie('admin')
      const newDocument = waitForDocument()
      await page.locator('#verify-after-switch').click()
      assert.equal((await newDocument).status(), 200)
      await waitFor(async () => (await name.textContent()) === replacement.profile)
      assert.ok(!(await page.locator('body').textContent()).includes(previous.profile))
      await authContinuity(context, 'admin')
      return
    }
    assert.equal(await page.locator('#b06-recovery-probe').getAttribute('data-actor'), previous.id)

    const { promise: releaseGate, resolve: releaseOldProfile } = Promise.withResolvers()
    const { promise: oldReplySettled, resolve: settleOldReply } = Promise.withResolvers()
    let oldRead
    let oldReply
    await page.addInitScript((previousName) => {
      window.oldProfilePublished = false
      new MutationObserver(() => {
        if (document.querySelector('#profile-name')?.textContent === previousName) window.oldProfilePublished = true
      }).observe(document, { subtree: true, childList: true, characterData: true })
    }, previous.profile)
    await page.route(requestUrl => requestUrl.pathname === '/api/bff/profile', async (route) => {
      if (oldRead || route.request().method() !== 'GET') return route.continue()
      oldRead = route.request()
      const response = await route.fetch({ timeout: 10_000 })
      oldReply = { status: response.status(), previousAccount: (await response.json()).profile?.display_name === previous.profile }
      await releaseGate
      try {
        await route.fulfill({ response })
      } catch (error) {
        if (!oldRead.failure()) throw error
      } finally {
        settleOldReply()
      }
    })
    try {
      await page.locator('#refresh-profile').click()
      await waitFor(() => oldReply, 15_000, 'the old profile request must reach the server before switching')
      assert.deepEqual(oldReply, { status: 200, previousAccount: true })
      await installCookie('admin')
      await authContinuity(context, 'admin')
      const newDocument = waitForDocument()
      await page.locator('#refresh-auth').click()
      assert.equal((await newDocument).status(), 200)
      await waitFor(async () => (await name.textContent()) === replacement.profile,
        20_000, 'the new account must get its own profile after readmission')
      releaseOldProfile()
      await oldReplySettled
      assert.equal(await page.evaluate(() => window.oldProfilePublished), false,
        'the replacement document must never publish the previous account profile')
      assert.equal(await name.textContent(), replacement.profile)
      assert.ok(!(await page.locator('body').textContent()).includes(previous.profile))
      assert.equal(await page.locator('#b06-recovery-probe').getAttribute('data-actor'), replacement.id)
      await authContinuity(context, 'admin')
    } finally {
      releaseOldProfile()
      await page.unrouteAll({ behavior: 'ignoreErrors' })
    }
  })
}

test('confirmation receipt uncertainty releases the pending lock without dispatching an effect', { timeout: 60_000 }, async (t) => {
  const faultFile = process.env.B06_CONFIRMATION_FAULT_FILE
  const proxyPath = process.env.B06_PROXY_EVENTS
  assert.ok(faultFile && proxyPath, 'the isolated confirmation fixture must be configured')
  const owner = fixture('owner')
  const target = fixture('confirmationTarget')
  const context = await browser.newContext()
  t.after(async () => {
    if (existsSync(faultFile)) unlinkSync(faultFile)
    await context.close()
  })
  await context.addCookies([{
    name: cookieName, value: await signedCookie('owner'), url: origin, httpOnly: true, sameSite: 'Lax',
  }])
  const page = await context.newPage()
  const url = new URL('/admin/b06-recovery', origin)
  url.searchParams.set('target', target.id)
  url.searchParams.set('unrelated', fixture('otherTarget').id)
  await page.goto(url.href)
  await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
  await waitFor(async () => parseOutput(await page.locator('#target-user').textContent())?.assigned_role === 'user')
  const baseline = events(proxyPath).length
  const statusRequests = []
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (path.startsWith('/api/bff/admin/operations/')) statusRequests.push(path)
  })
  await page.locator('#password').fill(owner.password)
  await page.locator('#totp').fill(totp(owner.totpSecret))
  writeFileSync(faultFile, 'uncertain-proof-receipt\n', { flag: 'wx', mode: 0o600 })
  const rejected = page.waitForResponse(response => response.request().method() === 'PATCH'
    && new URL(response.url()).pathname === `/api/bff/admin/users/${target.id}/role`)
  await page.locator('#submit-role-change').click()
  const response = await rejected
  assert.equal(response.status(), 503)
  assert.deepEqual(await response.json(), { statusCode: 503, statusMessage: 'ADMIN_CONFIRMATION_UNAVAILABLE' })
  await waitFor(async () => (await page.locator('#failure').textContent()) === 'ADMIN_CONFIRMATION_UNAVAILABLE')
  assert.equal(await page.locator('#pending').getAttribute('data-phase'), '')
  assert.deepEqual(await operationStorage(page), {})
  const eventsAfter = events(proxyPath).slice(baseline)
  const confirmation = eventsAfter.filter(event => event.kind === 'confirmation-fault')
  assert.equal(confirmation.length, 1)
  assert.equal(confirmation[0]?.upstream_status, 200)
  const operationId = confirmation[0]?.operation_id
  assert.match(operationId ?? '', /^[0-9a-f-]{36}$/)
  assert.equal(eventsAfter.filter(event => event.kind === 'effect').length, 0)
  assert.equal(parseOutput(await page.locator('#target-user').textContent())?.assigned_role, 'user')
  const c08 = await context.request.get(`${origin}/api/bff/admin/operations/${operationId}`)
  assert.equal(c08.status(), 200)
  assert.deepEqual(await c08.json(), { operation_id: operationId, outcome: 'unknown' })
  assert.deepEqual(statusRequests, [])
})
