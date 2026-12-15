import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const countPath = resolve(privateRoot, 's05a-read-counts.log')
const cookieName = 'next-auth.session-token'

let fixtures
let testSecret
let browser
const issuedCookieValues = new Set()

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function check(condition, message) {
  assert.equal(condition, true, message)
}

function checkKeys(value, expected, message) {
  check(isRecord(value), `${message} should be an object`)
  assert.deepEqual(Object.keys(value).sort(), [...expected].sort(), message)
}

function fixture(label) {
  const value = fixtures?.[label]
  check(isRecord(value), `the ${label} fixture should exist`)
  check(typeof value.id === 'string' && value.id.length > 0, `the ${label} fixture should have an identity`)
  check(typeof value.access === 'string' && value.access.length > 0, `the ${label} fixture should have an access token`)
  check(typeof value.refresh === 'string' && value.refresh.length > 0, `the ${label} fixture should have a refresh token`)
  check(Object.hasOwn(value, 'session'), `the ${label} fixture should include its backend session identifier`)
  return value
}

function countEvents() {
  return readFileSync(countPath, 'utf8').split('\n').filter(Boolean)
}

function countsAfter(start) {
  const counts = { context: 0, users: 0 }
  for (const name of countEvents().slice(start)) {
    if (Object.hasOwn(counts, name)) counts[name]++
  }
  return counts
}

function assertCounts(actual, expected, message) {
  assert.deepEqual(actual, expected, message)
}

function cookieNamesFromResponse(response) {
  const values = response.headersArray()
    .filter(header => header.name.toLowerCase() === 'set-cookie')
    .flatMap(header => header.value.split(/, (?=[^;,=]+=[^;,]+)/))
  return values.map(value => value.split(';', 1)[0]?.split('=', 1)[0]).filter(Boolean)
}

function hasSessionCookie(response) {
  return cookieNamesFromResponse(response).some(name => name === cookieName || name.startsWith(`${cookieName}.`))
}

function assertPrivateNoStore(response, message) {
  const value = response.headers()['cache-control'] ?? ''
  check(/private/i.test(value) && /no-store/i.test(value), `${message} should be private and no-store`)
}

function assertNoTokens(text, message) {
  check(!text.includes(testSecret), `${message} must not contain the server secret`)
  for (const issuedCookie of issuedCookieValues) {
    check(!text.includes(issuedCookie), `${message} must not contain a sealed Auth.js session cookie`)
  }
  for (const current of Object.values(fixtures ?? {})) {
    if (!isRecord(current)) continue
    if (typeof current.access === 'string' && current.access.length > 0) {
      check(!text.includes(current.access), `${message} must not contain an access token`)
    }
    if (typeof current.refresh === 'string' && current.refresh.length > 0) {
      check(!text.includes(current.refresh), `${message} must not contain a refresh token`)
    }
  }
}

function sanitizeDiagnostic(value) {
  let text = String(value)
  for (const sensitive of [testSecret, ...issuedCookieValues]) {
    if (sensitive) text = text.split(sensitive).join('[redacted]')
  }
  for (const current of Object.values(fixtures ?? {})) {
    if (!isRecord(current)) continue
    for (const sensitive of [current.access, current.refresh]) {
      if (typeof sensitive === 'string' && sensitive.length > 0) {
        text = text.split(sensitive).join('[redacted]')
      }
    }
  }
  text = text
    .replace(/(authorization\s*[:=]\s*bearer\s+)[^\s,;]+/gi, '$1[redacted]')
    .replace(/(next-auth\.session-token(?:\.\d+)?=)[^;\s]+/gi, '$1[redacted]')
    .replace(/(cookie\s*[:=]\s*)[^\r\n]+/gi, '$1[redacted]')
  return text.slice(0, 240)
}

async function makeCookie(label) {
  const current = fixture(label)
  const value = await encode({
    secret: testSecret,
    token: {
      user: { id: current.id, email: `${label}@s05a.test` },
      tokens: { accessToken: current.access, refreshToken: current.refresh },
    },
    maxAge: 3600,
  })
  issuedCookieValues.add(value)
  return value
}

async function makeContext(label) {
  const context = await browser.newContext()
  await context.addCookies([{
    name: cookieName,
    value: await makeCookie(label),
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

async function readJson(context, path, options = {}) {
  const response = await context.request.fetch(new URL(path, origin).href, {
    timeout: 20_000,
    ...options,
  })
  const text = await response.text()
  let body = null
  try {
    body = JSON.parse(text)
  } catch {
    // The caller asserts the expected response representation
  }
  return { response, body, text }
}

async function expectStatus(context, path, status, options = {}) {
  const result = await readJson(context, path, options)
  assert.equal(result.response.status(), status, `${path} should return HTTP ${status}`)
  check(isRecord(result.body), `${path} should return a JSON object`)
  return result
}

async function expectSessionIdentity(context, expectedId) {
  const result = await readJson(context, '/api/auth/session')
  assert.equal(result.response.status(), 200, 'the ordinary Auth.js session route should remain available')
  check(isRecord(result.body), 'the ordinary session response should be an object')
  check(isRecord(result.body.user), 'the ordinary session should retain its public user projection')
  check(result.body.user.id === expectedId, 'the ordinary session identity should match the issued cookie')
  check(!Object.hasOwn(result.body.user, 'accessToken'), 'the ordinary session projection should omit access tokens')
  check(!Object.hasOwn(result.body.user, 'refreshToken'), 'the ordinary session projection should omit refresh tokens')
  check(!Object.hasOwn(result.body, 'tokens'), 'the ordinary session response should omit token containers')
  assertNoTokens(result.text, 'the ordinary session response')
}

function attachBrowserDiagnostics(page) {
  const consoleErrors = []
  const consoleWarnings = []
  const pageErrors = []
  const failedRequests = []
  const requests = []
  const serverResponses = []
  page.on('console', (message) => {
    if (message.type() === 'error') consoleErrors.push(sanitizeDiagnostic(message.text()))
    if (message.type() === 'warning' || message.type() === 'warn') {
      consoleWarnings.push(sanitizeDiagnostic(message.text()))
    }
  })
  page.on('pageerror', error => pageErrors.push(sanitizeDiagnostic(error.message)))
  page.on('request', request => {
    const requestUrl = new URL(request.url())
    requests.push({
      type: request.resourceType(),
      method: request.method(),
      path: requestUrl.pathname,
      navigation: request.isNavigationRequest(),
    })
  })
  page.on('requestfailed', request => {
    const requestUrl = new URL(request.url())
    failedRequests.push(`${request.method()} ${requestUrl.pathname}`)
  })
  page.on('response', response => {
    const responseUrl = new URL(response.url())
    if (responseUrl.pathname.startsWith('/api/bff/admin/') && response.status() >= 500) {
      serverResponses.push(`${response.request().method()} ${responseUrl.pathname} ${response.status()}`)
    }
  })
  return { consoleErrors, consoleWarnings, pageErrors, failedRequests, requests, serverResponses }
}

function assertNoPageErrors(diagnostics, message) {
  assert.equal(diagnostics.pageErrors.length, 0, message)
}

function assertNoHydrationConsoleErrors(diagnostics, message) {
  const hydration = [...diagnostics.consoleErrors, ...diagnostics.consoleWarnings]
    .filter(entry => /hydration|hydrated|server rendered/i.test(entry))
  assert.deepEqual(hydration, [], message)
}

async function waitForHarness() {
  const deadline = Date.now() + 30_000
  while (Date.now() < deadline) {
    try {
      const response = await fetch(new URL('/probe-entry', origin), { signal: AbortSignal.timeout(1_000) })
      if (response.ok) return
    } catch {
      // The dev server may still be starting
    }
    await new Promise(resolveDelay => setTimeout(resolveDelay, 250))
  }
  throw new Error('The isolated Nuxt harness did not become ready on 38761')
}

async function waitWithTimeout(promise, timeoutMs, message) {
  let timer
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(message)), timeoutMs)
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

before(async () => {
  check(resolve(webRoot, 'test/s05a').startsWith(resolve(repositoryRoot, 'apps/web')), 'the test must run from apps/web')
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  for (const label of ['admin', 'support', 'user', 'expired']) fixture(label)
  testSecret = readFileSync(secretPath, 'utf8').trim()
  check(testSecret.length >= 48, 'the ephemeral server secret should have sufficient length')
  countEvents()
  await waitForHarness()
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
  const warmContext = await browser.newContext()
  try {
    const warmPage = await warmContext.newPage()
    await warmPage.goto(new URL('/probe-entry', origin).href, { waitUntil: 'domcontentloaded', timeout: 20_000 })
    await warmPage.locator('#enter').waitFor({ timeout: 10_000 })
    await warmPage.waitForLoadState('load')
  } finally {
    await warmContext.close()
  }
})

after(async () => {
  await browser?.close()
})

test('S05a real Nuxt and AuthServer acceptance', { timeout: 180_000 }, async (t) => {
  await t.test('C01-C05 direct BFF reads enforce role contracts and safe DTOs', async (t) => {
    const admin = await makeContext('admin')
    const support = await makeContext('support')
    const user = await makeContext('user')
    t.after(async () => Promise.all([admin.close(), support.close(), user.close()]))

    const adminId = fixture('admin').id
    const supportId = fixture('support').id
    const userId = fixture('user').id
    const targetId = userId

    const adminContext = await expectStatus(admin, '/api/bff/admin/context', 200)
    assertPrivateNoStore(adminContext.response, 'the administrative context response')
    checkKeys(adminContext.body, [
      'actor_user_id', 'assigned_role', 'effective_role', 'account_eligible', 'session_assurance',
      'capabilities', 'available_operations',
    ], 'the context DTO should contain only contract fields')
    check(adminContext.body.actor_user_id === adminId, 'the admin cookie should bind to its server actor')
    check(adminContext.body.effective_role === 'admin', 'the admin fixture should have admin authority')
    assertNoTokens(adminContext.text, 'the context DTO')

    const adminUsers = await expectStatus(admin, '/api/bff/admin/users?limit=10&offset=0', 200)
    assertPrivateNoStore(adminUsers.response, 'the user-list response')
    checkKeys(adminUsers.body, ['items', 'total', 'limit', 'offset'], 'the user-list DTO should contain only contract fields')
    check(Array.isArray(adminUsers.body.items), 'the user-list DTO should contain an array')
    if (adminUsers.body.items.length > 0) {
      checkKeys(adminUsers.body.items[0], ['user_id', 'email', 'assigned_role', 'status', 'email_verified'], 'each account DTO should be minimized')
    }
    assertNoTokens(adminUsers.text, 'the user-list DTO')

    const adminDetail = await expectStatus(admin, `/api/bff/admin/users/${targetId}`, 200)
    checkKeys(adminDetail.body, [
      'user_id', 'email', 'assigned_role', 'status', 'email_verified', 'available_actions',
    ], 'the account-detail DTO should contain only contract fields')
    assertNoTokens(adminDetail.text, 'the account-detail DTO')

    const adminSessions = await expectStatus(admin, `/api/bff/admin/users/${targetId}/sessions?limit=10&offset=0`, 200)
    checkKeys(adminSessions.body, ['items', 'limit', 'offset', 'has_more'], 'the session-list DTO should contain only contract fields')
    check(Array.isArray(adminSessions.body.items), 'the session-list DTO should contain an array')
    if (adminSessions.body.items.length > 0) {
      checkKeys(adminSessions.body.items[0], [
        'device_category', 'created_at', 'last_seen_at', 'expires_at', 'state',
      ], 'each third-party session DTO should omit selectors and identifying metadata')
    }
    assertNoTokens(adminSessions.text, 'the third-party session DTO')

    const adminAudit = await expectStatus(admin, '/api/bff/admin/audit?limit=5&offset=0', 200)
    checkKeys(adminAudit.body, ['items', 'limit', 'offset', 'has_more'], 'the audit DTO should contain only contract fields')
    check(Array.isArray(adminAudit.body.items), 'the audit DTO should contain an array')
    if (adminAudit.body.items.length > 0) {
      checkKeys(adminAudit.body.items[0], [
        'event_id', 'happened_at', 'actor_kind', 'actor_user_id', 'target_user_id', 'action', 'outcome',
        'reason', 'before_role', 'after_role', 'before_status', 'after_status',
        'actor_effective_role_at_event', 'actor_current_identity', 'target_current_identity',
      ], 'each audit DTO should contain only contract fields')
    }
    assertNoTokens(adminAudit.text, 'the audit DTO')

    const supportContext = await expectStatus(support, '/api/bff/admin/context', 200)
    check(supportContext.body.actor_user_id === supportId, 'the support cookie should bind to its server actor')
    check(supportContext.body.effective_role === 'support', 'the support fixture should have support authority')
    for (const path of [
      '/api/bff/admin/users?limit=10&offset=0',
      `/api/bff/admin/users/${targetId}`,
      `/api/bff/admin/users/${targetId}/sessions?limit=10&offset=0`,
    ]) {
      await expectStatus(support, path, 200)
    }
    const supportAudit = await expectStatus(support, '/api/bff/admin/audit?limit=5&offset=0', 403)
    check(supportAudit.body.statusMessage === 'ADMIN_FORBIDDEN', 'Support should be denied administrative audit')
    check(!hasSessionCookie(supportAudit.response), 'Support denial should preserve the ordinary Auth.js cookie')
    await expectSessionIdentity(support, supportId)

    const userPaths = [
      '/api/bff/admin/context',
      '/api/bff/admin/users?limit=10&offset=0',
      `/api/bff/admin/users/${targetId}`,
      `/api/bff/admin/users/${targetId}/sessions?limit=10&offset=0`,
      '/api/bff/admin/audit?limit=5&offset=0',
    ]
    for (const path of userPaths) {
      const denied = await expectStatus(user, path, 403)
      check(denied.body.statusMessage === 'ADMIN_FORBIDDEN', `User should be denied ${path}`)
      check(!hasSessionCookie(denied.response), 'administrative denial should preserve the ordinary Auth.js cookie')
    }
    await expectSessionIdentity(user, userId)

    const spoofedIdentity = await expectStatus(admin, '/api/bff/admin/context', 200, {
      headers: {
        'X-Actor-User-ID': userId,
        'X-Forwarded-For': '203.0.113.41',
        Origin: 'null',
      },
    })
    check(spoofedIdentity.body.actor_user_id === adminId, 'client-supplied identity and IP headers must not replace the cookie authority')
    const spoofedBearer = await expectStatus(admin, '/api/bff/admin/context', 400, {
      headers: { Authorization: 'Bearer s05a-browser-supplied-value' },
    })
    check(spoofedBearer.body.statusMessage === 'ADMIN_INVALID_REQUEST', 'a client-supplied bearer header must be rejected')
    const duplicateQuery = await expectStatus(admin, '/api/bff/admin/users?limit=10&limit=20', 400)
    check(duplicateQuery.body.statusMessage === 'ADMIN_INVALID_REQUEST', 'duplicate read query keys must be rejected')
    const literal = await expectStatus(admin, '/api/bff/admin/users?search=%EF%BB%BF', 200)
    check(adminUsers.body.total > 0 && literal.body.total === 0,
      'U+FEFF must remain a literal filter against the synthetic accounts')
  })

  await t.test('expired access token refresh survives SSR and rotates the sealed cookie with multiple Auth.js cookies', async (t) => {
    const context = await makeContext('expired')
    t.after(() => context.close())
    const before = (await context.cookies(origin)).find(cookie => cookie.name === cookieName)
    check(Boolean(before), 'the test context should hold its initial session cookie')
    const page = await context.newPage()
    const diagnostics = attachBrowserDiagnostics(page)
    await page.goto(new URL('/probe-entry', origin).href, { waitUntil: 'domcontentloaded', timeout: 20_000 })
    await page.locator('#enter').waitFor({ timeout: 10_000 })
    const start = countEvents().length
    const response = await page.goto(new URL('/admin/probe-first', origin).href, {
      waitUntil: 'domcontentloaded', timeout: 20_000,
    })
    assert.equal(response?.status(), 200, 'SSR with an expired access token should refresh and admit the page')
    assertPrivateNoStore(response, 'the refreshed administrative SSR document')
    const html = await response.text()
    check(html.includes(`data-id="${fixture('expired').id}"`), 'the refreshed SSR document should retain the backend identity')
    assertNoTokens(html, 'the refreshed SSR document and payload')
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 10_000 })
    check(await page.locator('#admitted').getAttribute('data-id') === fixture('expired').id, 'hydration should preserve the refreshed session identity')
    assertNoPageErrors(diagnostics, 'SSR refresh should not produce uncaught browser errors')
    assertNoHydrationConsoleErrors(diagnostics, 'SSR refresh should not produce hydration diagnostics')
    const refreshPageRequests = diagnostics.requests.filter(request => request.path === '/admin/probe-first'
      || request.path.startsWith('/api/bff/admin/'))
    t.diagnostic(`refresh browser request types ${JSON.stringify(refreshPageRequests)}; server reads ${JSON.stringify(countsAfter(start))}`)
    assert.equal(refreshPageRequests.filter(request => request.type === 'document'
      && request.path === '/admin/probe-first').length, 1, 'refresh should not trigger an unexpected document reload')
    assertCounts(countsAfter(start), { context: 1, users: 1 }, 'SSR refresh should make one context and one page-data read')

    const setCookieEntries = (await response.headersArray())
      .filter(header => header.name.toLowerCase() === 'set-cookie')
      .map(header => {
        const pair = header.value.split(';', 1)[0] ?? ''
        const separator = pair.indexOf('=')
        return separator > 0 ? { name: pair.slice(0, separator), value: pair.slice(separator + 1) } : null
      })
      .filter(entry => entry !== null)
    const sessionCookieEntries = setCookieEntries.filter(entry =>
      entry.name === cookieName || entry.name.startsWith(`${cookieName}.`),
    )
    const callbackCookieEntries = setCookieEntries.filter(entry => entry.name === 'next-auth.callback-url')
    const callbackCookieValues = new Set(callbackCookieEntries.map(entry => entry.value))
    const decodedSessionCookies = await Promise.all(sessionCookieEntries.map(async entry => {
      try {
        return await nextAuthJwt.decode({ token: entry.value, secret: testSecret })
      } catch {
        return null
      }
    }))
    const tokenPairs = new Set()
    for (const payload of decodedSessionCookies) {
      const user = isRecord(payload) && isRecord(payload.user) ? payload.user : null
      const tokens = isRecord(payload) && isRecord(payload.tokens) ? payload.tokens : null
      check(user?.id === fixture('expired').id, 'every repeated session cookie must preserve the refreshed actor')
      check(typeof tokens?.accessToken === 'string' && typeof tokens.refreshToken === 'string', 'every repeated session cookie must carry a complete token pair')
      check(!html.includes(tokens.accessToken) && !html.includes(tokens.refreshToken),
        'the refreshed backend tokens must not appear in SSR HTML or payload')
      tokenPairs.add(JSON.stringify([tokens.accessToken, tokens.refreshToken]))
    }
    const distinctCookieNames = new Set(setCookieEntries.map(entry => entry.name))
    t.diagnostic(`SSR refresh Set-Cookie counts ${JSON.stringify({
      session: sessionCookieEntries.length,
      callbackUrl: callbackCookieEntries.length,
      distinctCallbackUrls: callbackCookieValues.size,
      csrf: setCookieEntries.filter(entry => /^(?:(?:__Host-)?next-auth\.csrf-token)$/.test(entry.name)).length,
      distinctNames: distinctCookieNames.size,
      distinctSessionTokenPairs: tokenPairs.size,
    })}`)
    check(sessionCookieEntries.length > 0, 'SSR should forward at least one sealed session cookie')
    check(callbackCookieEntries.length > 0, 'SSR should forward the callback URL cookie separately')
    check(callbackCookieValues.size === 1, 'repeated callback URL cookies should carry one consistent value')
    check(distinctCookieNames.size >= 2, 'SSR refresh should preserve multiple Set-Cookie names')
    check(tokenPairs.size === 1, 'repeated session cookies should carry one consistent refreshed token pair')
    const afterCookie = (await context.cookies(origin)).find(cookie => cookie.name === cookieName)
    check(Boolean(afterCookie), 'the browser context should retain a rotated Auth.js cookie')
    check(afterCookie.value !== before.value, 'the sealed Auth.js cookie should rotate after refresh')
    issuedCookieValues.add(afterCookie.value)
    check(!html.includes(afterCookie.value), 'the refreshed sealed session cookie must not appear in HTML or payload')
    const refreshedRead = await expectStatus(context, '/api/bff/admin/context', 200)
    check(refreshedRead.body.actor_user_id === fixture('expired').id, 'the rotated token pair should remain valid at the BFF boundary')
    assertPrivateNoStore(refreshedRead.response, 'the post-refresh context response')
    await expectSessionIdentity(context, fixture('expired').id)
  })

  await t.test('SSR payload and hydration are private, isolated and do not duplicate reads', async (t) => {
    const admin = await makeContext('admin')
    const support = await makeContext('support')
    t.after(async () => Promise.all([admin.close(), support.close()]))
    const start = countEvents().length
    const [adminResponse, supportResponse] = await Promise.all([
      admin.request.get(new URL('/admin/probe-first', origin).href, { timeout: 20_000 }),
      support.request.get(new URL('/admin/probe-first', origin).href, { timeout: 20_000 }),
    ])
    assert.equal(adminResponse.status(), 200, 'admin direct SSR should admit the page')
    assert.equal(supportResponse.status(), 200, 'support direct SSR should admit the page')
    assertPrivateNoStore(adminResponse, 'admin SSR HTML')
    assertPrivateNoStore(supportResponse, 'support SSR HTML')
    const adminHtml = await adminResponse.text()
    const supportHtml = await supportResponse.text()
    const adminId = fixture('admin').id
    const supportId = fixture('support').id
    check(adminHtml.includes(`data-actor="${adminId}"`), 'admin SSR HTML should include only its admitted context')
    check(supportHtml.includes(`data-actor="${supportId}"`), 'support SSR HTML should include only its admitted context')
    check(!adminHtml.includes(`data-actor="${supportId}"`), 'the admin SSR context marker must not contain the support identity')
    check(!supportHtml.includes(`data-actor="${adminId}"`), 'the support SSR context marker must not contain the admin identity')
    check(adminHtml.includes('actor_user_id') && supportHtml.includes('actor_user_id'), 'each Nuxt payload should serialize administrative context')
    assertNoTokens(adminHtml, 'admin SSR HTML and payload')
    assertNoTokens(supportHtml, 'support SSR HTML and payload')
    const concurrentCounts = countsAfter(start)
    assertCounts(concurrentCounts, { context: 2, users: 2 }, 'two concurrent SSR identities should each perform one context and one users read')

    const pageContext = await makeContext('admin')
    t.after(() => pageContext.close())
    const page = await pageContext.newPage()
    const diagnostics = attachBrowserDiagnostics(page)
    const hydrationStart = countEvents().length
    const response = await page.goto(new URL('/admin/probe-first', origin).href, { waitUntil: 'domcontentloaded', timeout: 20_000 })
    assert.equal(response?.status(), 200, 'the browser should receive the admitted SSR document')
    assertPrivateNoStore(response, 'the hydrated SSR document')
    const originalHtml = await response.text()
    check(originalHtml.includes(`data-mounted="false"`) && originalHtml.includes(`data-id="${fixture('admin').id}"`), 'the original response should contain the private SSR view before hydration')
    assertNoTokens(originalHtml, 'the original SSR document and payload')
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 10_000 })
    check(await page.locator('#admitted').getAttribute('data-id') === fixture('admin').id, 'hydration should preserve the SSR actor identity')
    assertNoPageErrors(diagnostics, 'the initial hydration should not produce uncaught browser errors')
    assertNoHydrationConsoleErrors(diagnostics, 'the initial hydration should not produce browser hydration diagnostics')
    assert.equal(diagnostics.serverResponses.length, 0, 'the initial browser flow should not receive an administrative 5xx response')
    assertCounts(countsAfter(hydrationStart), { context: 1, users: 1 }, 'hydration should reuse the SSR context and users payload')

    const navigationStart = countEvents().length
    await page.locator('#next').click()
    await page.waitForURL('**/admin/probe-second')
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 10_000 })
    check(await page.locator('#admitted').getAttribute('data-id') === fixture('admin').id, 'CSR navigation should retain the current server identity')
    assertCounts(countsAfter(navigationStart), { context: 1, users: 1 }, 'CSR navigation should reauthorize and load its own page data once')
    await page.goBack()
    await page.waitForURL(url => url.pathname === '/admin/probe-first' && url.searchParams.get('search') === null)
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 10_000 })
    check(await page.locator('#admitted').getAttribute('data-id') === fixture('admin').id, 'history navigation should not restore a different identity')
    assertNoPageErrors(diagnostics, 'CSR and history navigation should not produce uncaught browser errors')
  })

  await t.test('obsolete delayed success and error cannot replace the current query result', async (t) => {
    for (const outcome of ['success', 'error']) {
      await t.test(`late ${outcome} is ignored after a newer query completes`, async (t) => {
        const context = await makeContext('admin')
        t.after(() => context.close())
        const page = await context.newPage()
        const diagnostics = attachBrowserDiagnostics(page)
        let release
        let resolveIntercepted
        const gate = new Promise(resolveGate => { release = resolveGate })
        const intercepted = new Promise(resolveSignal => { resolveIntercepted = resolveSignal })
        let held = false

        await page.route('**/api/bff/admin/users*', async (route) => {
          const requestUrl = new URL(route.request().url())
          if (requestUrl.searchParams.get('search') === '__s05a_slow__' && !held) {
            held = true
            resolveIntercepted()
            await gate
            if (outcome === 'success') {
              await route.fulfill({
                status: 200,
                json: {
                  items: [{
                    user_id: fixture('user').id,
                    email: 'obsolete@example.test',
                    assigned_role: 'user',
                    status: 'active',
                    email_verified: true,
                  }],
                  total: 1, limit: 10, offset: 0,
                },
              })
            } else {
              await route.fulfill({
                status: 503,
                contentType: 'application/json',
                body: JSON.stringify({ statusCode: 503, statusMessage: 'ADMIN_SERVICE_UNAVAILABLE' }),
              })
            }
            return
          }
          await route.continue()
        })

        try {
          await page.goto(new URL('/admin/probe-first', origin).href, { waitUntil: 'domcontentloaded', timeout: 20_000 })
          await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 10_000 })
          await page.locator('#slow-search').click()
          await waitWithTimeout(intercepted, 15_000, 'the initial client-side users request was not intercepted')
          await page.locator('#empty-search').click()
          await page.locator('#admin-probe[data-settled-search="__s05a_no_match__"]').waitFor({ timeout: 10_000 })
          await page.locator('#admitted[data-total="0"]').waitFor({ timeout: 10_000 })
          check(await page.locator('#admitted').getAttribute('data-id') === fixture('admin').id, 'the newer query should belong to the current admin identity')
          release()
          await page.locator('#admin-probe[data-settled-search="__s05a_slow__"]').waitFor({ timeout: 10_000 })
          check(await page.locator('#admitted').getAttribute('data-total') === '0', 'the obsolete response must not replace the current empty result')
          check(await page.locator('#admitted').getAttribute('data-error') === null, 'the obsolete response must not publish an error')
          check(await page.locator('#admitted').getAttribute('data-pending') === 'false', 'the obsolete response must leave the current result settled')
          assertNoPageErrors(diagnostics, 'obsolete responses should not produce uncaught browser errors')
          assertNoHydrationConsoleErrors(diagnostics, 'obsolete responses should not cause hydration diagnostics')
        } finally {
          release()
          await page.unroute('**/api/bff/admin/users*')
        }
      })
    }
  })

  await t.test('ordinary administrative denial preserves auth, while confirmed backend revocation clears the session', async (t) => {
    const userContext = await makeContext('user')
    t.after(() => userContext.close())
    const denied = await expectStatus(userContext, '/api/bff/admin/context', 403)
    check(!hasSessionCookie(denied.response), 'ordinary-valid administrative denial must not clear the Auth.js session')
    const deniedSsr = await userContext.request.get(new URL('/admin/probe-first', origin).href, { timeout: 20_000 })
    assert.equal(deniedSsr.status(), 403, 'direct SSR for an ordinary User should be denied before page rendering')
    const deniedHtml = await deniedSsr.text()
    check(!deniedHtml.includes('id="admitted"'), 'ordinary-valid SSR denial must withhold the protected page')
    assertNoTokens(deniedHtml, 'the denied SSR document')
    await expectSessionIdentity(userContext, fixture('user').id)

    const revoker = await makeContext('admin')
    const admin = await makeContext('admin')
    const direct = await makeContext('admin')
    t.after(async () => Promise.all([revoker.close(), admin.close(), direct.close()]))
    const page = await admin.newPage()
    const diagnostics = attachBrowserDiagnostics(page)
    await page.goto(new URL('/admin/probe-first', origin).href, { waitUntil: 'domcontentloaded', timeout: 20_000 })
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 10_000 })
    const logout = await expectStatus(revoker, '/api/bff/auth/logout', 200, {
      method: 'POST',
      headers: { Origin: origin },
    })
    check(logout.body.status === 'ok', 'the real logout endpoint should revoke the isolated admin fixture')
    const revokedContext = await expectStatus(direct, '/api/bff/admin/context', 401)
    assert.equal(revokedContext.response.statusText(), 'SESSION_REVOKED')
    check(revokedContext.body.statusMessage === 'SESSION_REVOKED', 'the revoked fixture should be recognized as confirmed session loss')
    check(hasSessionCookie(revokedContext.response), 'confirmed session loss should emit a session-cookie deletion')
    check(!(await direct.cookies(origin)).some(cookie => cookie.name === cookieName), 'the direct cookie jar should remove the revoked session')
    const browserLoss = page.waitForResponse(response =>
      new URL(response.url()).pathname === '/api/bff/admin/context' && response.status() === 401)
    await page.evaluate(() => window.dispatchEvent(new Event('focus')))
    assert.equal((await browserLoss).statusText(), 'SESSION_REVOKED')
    await page.waitForURL(url => url.pathname === '/login', { timeout: 10_000 })
    check(await page.locator('#admitted').count() === 0, 'confirmed backend revocation must not leave administrative content visible')
    check(!(await admin.cookies(origin)).some(cookie => cookie.name === cookieName), 'the active tab should clear the revoked session')
    const ordinarySession = await readJson(admin, '/api/auth/session')
    check(isRecord(ordinarySession.body) && !Object.hasOwn(ordinarySession.body, 'user'), 'confirmed backend revocation should clear the ordinary session')
    assertNoTokens(ordinarySession.text, 'the cleared ordinary session response')
    assertNoPageErrors(diagnostics, 'confirmed revocation should not produce uncaught browser errors')
    assertNoHydrationConsoleErrors(diagnostics, 'confirmed revocation should not produce hydration diagnostics')
  })
})
