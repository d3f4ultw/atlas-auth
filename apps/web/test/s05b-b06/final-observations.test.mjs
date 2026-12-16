import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { before, after, test } from 'node:test'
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
const issuedCookies = []

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(value && typeof value === 'object', `fixture ${label} should exist`)
  for (const key of ['id', 'session', 'access', 'refresh', 'email', 'password', 'totpSecret']) {
    assert.equal(typeof value[key], 'string', `${label}.${key} should be a string`)
    assert.ok(value[key].length, `${label}.${key} should be nonempty`)
  }
  return value
}

async function signedCookie(label) {
  const actor = fixture(label)
  const value = await encode({
    secret: testSecret,
    token: { user: { id: actor.id, email: actor.email }, tokens: { accessToken: actor.access, refreshToken: actor.refresh } },
    maxAge: 3600,
  })
  issuedCookies.push(value)
  return value
}

function totp(secretHex, now = Date.now()) {
  const key = Buffer.from(secretHex, 'hex')
  const message = Buffer.alloc(8)
  message.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)))
  const digest = createHmac('sha1', key).update(message).digest()
  const offset = digest[digest.length - 1] & 0x0f
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

function events(path) {
  assert.ok(path && existsSync(path), 'B06_PROXY_EVENTS should identify task-owned sanitized proxy metadata')
  return readFileSync(path, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line))
}

async function waitFor(predicate, timeoutMs = 25_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const value = await predicate()
    if (value) return value
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  assert.fail('timed out waiting for B06 browser state')
}

function output(page, selector) {
  return page.locator(selector).textContent().then(value => JSON.parse(value || 'null'))
}

function operationStorage(page) {
  return page.evaluate(() => Object.fromEntries(Object.entries(sessionStorage)
    .filter(([key]) => key !== 'vue-router:scroll')))
}

async function openProbe(label, targetId, unrelatedId) {
  const context = await browser.newContext()
  await context.addCookies([{ name: cookieName, value: await signedCookie(label), url: origin, httpOnly: true, sameSite: 'Lax' }])
  const page = await context.newPage()
  const url = new URL('/admin/b06-recovery', origin)
  url.searchParams.set('target', targetId)
  url.searchParams.set('unrelated', unrelatedId)
  await page.goto(url.href)
  await page.waitForSelector('#b06-recovery-probe[data-mounted="true"]')
  await waitFor(async () => (await output(page, '#target-user'))?.assigned_role === 'user')
  return { context, page }
}

async function submitAndLose({ context, page }, dropFile) {
  await page.locator('#password').fill(fixture('owner').password)
  await page.locator('#totp').fill(totp(fixture('owner').totpSecret))
  writeFileSync(dropFile, 'drop-after-commit\n', { flag: 'wx', mode: 0o600 })
  await page.locator('#submit-role-change').click()
  await waitFor(async () => (await page.locator('#pending').getAttribute('data-phase')) === 'unresolved')
  assert.equal((await output(page, '#target-user'))?.assigned_role, 'user', 'cached target remains unchanged while outcome is unknown')
  const id = await page.locator('#pending').getAttribute('data-operation-id')
  assert.match(id ?? '', /^[0-9a-f-]{36}$/i)
  const response = await context.request.get(`${origin}/api/auth/session`)
  assert.equal(response.status(), 200)
  const { adminSessionContinuity: continuity } = await response.json()
  assert.match(continuity ?? '', /^[A-Za-z0-9_-]{43}$/)
  const record = JSON.stringify({ operation_id: id, session_continuity: continuity })
  assert.deepEqual(await operationStorage(page), { 'admin-pending-operation': record },
    'session storage should contain only this tab operation UUID and its opaque continuity')
  return { id, record }
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  testSecret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(testSecret.length > 0)
  for (const label of ['owner', 'alternate', 'roleTarget', 'confirmedTarget', 'otherTarget']) fixture(label)
  assert.equal(fixture('alternate').id, fixture('owner').id)
  assert.equal(fixture('alternate').session === fixture('owner').session, false)
  browser = await chromium.launch({ headless: true, executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium' })
})

after(async () => {
  await browser?.close()
})

test('independent tabs retain one pending operation each and reconcile exact-session effects', { timeout: 180_000 }, async () => {
  const proxyPath = process.env.B06_PROXY_EVENTS
  const dropFile = process.env.B06_DROP_FILE
  assert.ok(proxyPath && dropFile, 'task-owned B06 proxy events and response-drop marker are required')
  const targetA = fixture('roleTarget')
  const targetB = fixture('confirmedTarget')
  const unrelated = fixture('otherTarget')
  const baseline = events(proxyPath)
  const a = await openProbe('owner', targetA.id, unrelated.id)
  const b = await openProbe('owner', targetB.id, unrelated.id)
  const patchRequests = new Map([[a.page, 0], [b.page, 0]])
  const watchedRequests = new Map([[a.page, { context: 0, unrelated: 0 }], [b.page, { context: 0, unrelated: 0 }]])
  for (const page of patchRequests.keys()) {
    page.on('request', request => {
      const path = new URL(request.url()).pathname
      const watched = watchedRequests.get(page)
      if (request.method() === 'GET' && path === '/api/bff/admin/context') watched.context += 1
      if (request.method() === 'GET' && path === `/api/bff/admin/users/${unrelated.id}`) watched.unrelated += 1
      if (request.method() === 'PATCH' && /\/api\/bff\/admin\/users\/[^/]+\/role$/.test(new URL(request.url()).pathname)) {
        patchRequests.set(page, patchRequests.get(page) + 1)
      }
    })
  }
  const alternate = await browser.newContext()
  try {
    const unrelatedBeforeA = await output(a.page, '#unrelated-user')
    const unrelatedBeforeB = await output(b.page, '#unrelated-user')
    assert.deepEqual(unrelatedBeforeA, unrelatedBeforeB)

    const { id: idA } = await submitAndLose(a, dropFile)
    // A separate marker consumes exactly the next committed PATCH response.
    const { id: idB, record: recordB } = await submitAndLose(b, dropFile)
    assert.notEqual(idA, idB, 'each tab must retain its own operation ID')
    assert.equal(await a.page.locator('#pending').getAttribute('data-operation-id'), idA)
    assert.equal(await b.page.locator('#pending').getAttribute('data-operation-id'), idB)

    // The same tab cannot start another PATCH while its first result is unresolved.
    await a.page.locator('#submit-role-change').click()
    await waitFor(async () => (await a.page.locator('#failure').textContent()) !== '')
    assert.equal(await a.page.locator('#pending').getAttribute('data-operation-id'), idA)
    assert.equal(patchRequests.get(a.page), 1, 'the blocked same-tab resubmission must not dispatch another PATCH')

    const authBefore = await Promise.all([a.context.request.get(`${origin}/api/auth/session`), b.context.request.get(`${origin}/api/auth/session`)])
    assert.equal(authBefore[0].status(), 200)
    assert.equal(authBefore[1].status(), 200)
    const contextBaseline = events(proxyPath).filter(event => event.kind === 'context').length
    const requestBaseline = new Map([...watchedRequests].map(([page, counts]) => [page, { ...counts }]))

    await alternate.addCookies([{ name: cookieName, value: await signedCookie('alternate'), url: origin, httpOnly: true, sameSite: 'Lax' }])
    const alternateStatus = await alternate.request.get(`${origin}/api/bff/admin/operations/${idA}`)
    assert.equal(alternateStatus.status(), 200)
    assert.deepEqual(await alternateStatus.json(), { operation_id: idA, outcome: 'unknown' }, 'other exact session learns no operation outcome')

    await a.page.locator('#reconcile').click()
    await waitFor(async () => (await output(a.page, '#last-status'))?.outcome === 'committed')
    assert.deepEqual(await operationStorage(b.page), { 'admin-pending-operation': recordB }, 'resolving A must preserve B')
    await b.page.locator('#reconcile').click()
    await waitFor(async () => (await output(b.page, '#last-status'))?.outcome === 'committed')
    assert.deepEqual(await output(a.page, '#last-status'), { operation_id: idA, outcome: 'committed' })
    assert.deepEqual(await output(b.page, '#last-status'), { operation_id: idB, outcome: 'committed' })
    await waitFor(async () => (await output(a.page, '#target-user'))?.assigned_role === 'support' && (await output(b.page, '#target-user'))?.assigned_role === 'support')
    assert.equal((await output(a.page, '#target-user'))?.assigned_role, 'support')
    assert.equal((await output(b.page, '#target-user'))?.assigned_role, 'support')
    assert.deepEqual(await output(a.page, '#unrelated-user'), unrelatedBeforeA, 'target refresh must preserve unrelated account data')
    assert.deepEqual(await output(b.page, '#unrelated-user'), unrelatedBeforeB, 'second targeted refresh must preserve unrelated account data')
    assert.deepEqual(await operationStorage(a.page), {}, 'confirmed operation A should clear its tab storage')
    assert.deepEqual(await operationStorage(b.page), {}, 'confirmed operation B should clear its tab storage')
    const authAfter = await Promise.all([a.context.request.get(`${origin}/api/auth/session`), b.context.request.get(`${origin}/api/auth/session`)])
    assert.equal(authAfter[0].status(), 200, 'ordinary Auth.js session should survive operation reconciliation')
    assert.equal(authAfter[1].status(), 200, 'ordinary Auth.js session should survive operation reconciliation in the other tab')
    for (const response of [...authBefore, ...authAfter]) {
      const session = await response.json()
      assert.equal(session.user?.id, fixture('owner').id)
    }

    const finalEvents = events(proxyPath).slice(baseline.length)
    const effects = finalEvents.filter(event => event.kind === 'effect')
    assert.equal(effects.length, 2, 'both independent mutations should have exactly one effect')
    assert.deepEqual(effects.map(event => event.operation_id), [idA, idB], 'each effect must match its retained ID')
    assert.ok(effects.every(event => event.status === 200 && event.dropped), 'both committed responses should be lost')
    assert.ok(finalEvents.filter(event => event.kind === 'context').length >= 2, 'confirmed effects should refresh admin context')
    assert.ok(events(proxyPath).filter(event => event.kind === 'context').length >= contextBaseline + 2, 'each committed operation should cause a context refresh')
    for (const [page, counts] of watchedRequests) {
      assert.ok(counts.context > requestBaseline.get(page).context, 'each page should refresh C01 context after reconciliation')
      assert.equal(counts.unrelated, requestBaseline.get(page).unrelated, 'reconciliation must not refetch unrelated target details')
    }
    assert.ok(finalEvents.every(event => !Object.hasOwn(event, 'body') && !Object.hasOwn(event, 'headers')), 'event metadata must omit bodies and credential headers')
  } finally {
    if (existsSync(dropFile)) unlinkSync(dropFile)
    await Promise.all([a.context.close(), b.context.close(), alternate.close()])
  }
})
