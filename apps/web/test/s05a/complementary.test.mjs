import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { connect } from 'node:net'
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
const readyPath = resolve(privateRoot, 's05a-ready')
const cookieName = 'next-auth.session-token'

const readCases = [
  { name: 'C01 context', path: '/api/bff/admin/context' },
  { name: 'C02 users', path: '/api/bff/admin/users?limit=10&offset=0' },
  { name: 'C03 user detail', path: null },
  { name: 'C04 sessions', path: null },
  { name: 'C05 audit', path: '/api/bff/admin/audit?limit=5&offset=0' },
]
const requireColdStart = process.env.S05A_COLD_START !== '0'

let fixtures
let testSecret
let browser
const issuedCookieValues = new Set()
const adminControlMetadata = new Map()

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function check(condition, message) {
  assert.equal(condition, true, message)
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

function routePath(name) {
  const userId = fixture('user').id
  if (name === 'C03 user detail') return `/api/bff/admin/users/${userId}`
  if (name === 'C04 sessions') return `/api/bff/admin/users/${userId}/sessions?limit=10&offset=0`
  return readCases.find(route => route.name === name)?.path ?? ''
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

function dtoMetadata(body, text) {
  const result = {
    topLevelKeys: isRecord(body) ? Object.keys(body).sort() : [],
    textLength: text.length,
  }
  if (isRecord(body) && Array.isArray(body.items)) {
    result.itemCount = body.items.length
    result.firstItemKeys = isRecord(body.items[0]) ? Object.keys(body.items[0]).sort() : []
  }
  if (isRecord(body) && Array.isArray(body.available_operations)) {
    result.operationCount = body.available_operations.length
  }
  if (isRecord(body) && Array.isArray(body.capabilities)) {
    result.capabilityCount = body.capabilities.length
  }
  return result
}

function assertPrivateNoStore(response, message) {
  const value = response.headers()['cache-control'] ?? ''
  check(/private/i.test(value) && /no-store/i.test(value), `${message} should be private and no-store`)
}

function assertNoTokens(text, message) {
  check(!text.includes(testSecret), `${message} must not contain the server secret`)
  for (const value of issuedCookieValues) {
    check(!text.includes(value), `${message} must not contain a sealed Auth.js session cookie`)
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

async function makeCookie(tokenLabel, profileLabel) {
  const tokenActor = fixture(tokenLabel)
  const profile = fixture(profileLabel)
  const value = await encode({
    secret: testSecret,
    token: {
      user: { id: profile.id, email: `${profileLabel}@s05a.test` },
      tokens: { accessToken: tokenActor.access, refreshToken: tokenActor.refresh },
    },
    maxAge: 3600,
  })
  issuedCookieValues.add(value)
  return value
}

async function makeContext(tokenLabel, profileLabel) {
  const context = await browser.newContext()
  await context.addCookies([{
    name: cookieName,
    value: await makeCookie(tokenLabel, profileLabel),
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

async function readJson(context, path) {
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  let body = null
  try {
    body = JSON.parse(text)
  } catch {
    // The assertion reports an unexpected response representation
  }
  return { response, body, text }
}

async function expectSessionProfile(context, expectedId, message) {
  const result = await readJson(context, '/api/auth/session')
  assert.equal(result.response.status(), 200, `${message} should retain the ordinary Auth.js session`)
  check(isRecord(result.body) && isRecord(result.body.user), `${message} should expose the public user projection`)
  assert.equal(result.body.user.id, expectedId, `${message} should retain the sealed profile identity`)
  check(!Object.hasOwn(result.body.user, 'accessToken'), `${message} should omit access tokens`)
  check(!Object.hasOwn(result.body.user, 'refreshToken'), `${message} should omit refresh tokens`)
  assertNoTokens(result.text, message)
}

function attachDiagnostics(page) {
  const errors = []
  const warnings = []
  const pageErrors = []
  const requests = []
  page.on('console', message => {
    if (message.type() === 'error') errors.push(sanitizeDiagnostic(message.text()))
    if (message.type() === 'warning' || message.type() === 'warn') warnings.push(sanitizeDiagnostic(message.text()))
  })
  page.on('pageerror', error => pageErrors.push(sanitizeDiagnostic(error.message)))
  page.on('request', request => {
    const url = new URL(request.url())
    requests.push({
      type: request.resourceType(),
      method: request.method(),
      path: url.pathname,
      navigation: request.isNavigationRequest(),
    })
  })
  return { errors, warnings, pageErrors, requests }
}

function assertNoHydrationDiagnostics(diagnostics, message) {
  const matches = [...diagnostics.errors, ...diagnostics.warnings]
    .filter(entry => /hydration|hydrated|server rendered/i.test(entry))
  assert.deepEqual(matches, [], message)
}

async function waitForListener() {
  const deadline = Date.now() + 60_000
  while (Date.now() < deadline) {
    try {
      await new Promise((resolveConnection, rejectConnection) => {
        const socket = connect({ host: '127.0.0.1', port: 38761 })
        socket.once('connect', () => {
          socket.end()
          resolveConnection()
        })
        socket.once('error', rejectConnection)
      })
      return
    } catch {
      await new Promise(resolveDelay => setTimeout(resolveDelay, 250))
    }
  }
  throw new Error('The isolated Nuxt harness did not listen on 38761')
}

async function waitForReadyMarker() {
  const deadline = Date.now() + 120_000
  while (Date.now() < deadline) {
    try {
      if (readFileSync(readyPath, 'utf8') === 'ready\n') return
    } catch {
      // Nuxt is still building before it marks the Vite server and client ready
    }
    await new Promise(resolveDelay => setTimeout(resolveDelay, 100))
  }
  throw new Error('The isolated Nuxt and Vite harness did not become ready')
}

async function waitForPromise(promise, timeoutMs, message) {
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
  if (requireColdStart) check(countEvents().length === 0, 'the cold browser run must begin with no Nuxt SSR reads')
  await waitForReadyMarker()
  await waitForListener()
  if (requireColdStart) check(countEvents().length === 0, 'TCP readiness must not warm Nuxt SSR routes')
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('cold Nuxt first browser request performs one SSR read per resource', {
  timeout: 120_000,
  skip: requireColdStart ? false : 'S05A_COLD_START=0 permits an already-used harness',
}, async (t) => {
  const context = await makeContext('admin', 'admin')
  try {
    const page = await context.newPage()
    const diagnostics = attachDiagnostics(page)
    const adminId = fixture('admin').id
    const start = countEvents().length
    assert.equal(start, 0, 'the protected page should be the first Nuxt SSR request')

    const initialResponse = await page.goto(new URL('/admin/probe-first', origin).href, {
      waitUntil: 'domcontentloaded',
      timeout: 90_000,
    })
    assert.equal(initialResponse?.status(), 200, 'cold SSR should admit the valid admin cookie')
    assertPrivateNoStore(initialResponse, 'the first cold SSR document')
    const initialHtml = await initialResponse.text()
    check(initialHtml.includes(`data-actor="${adminId}"`), 'cold SSR should render the authenticated admin context')
    check(initialHtml.includes(`data-id="${adminId}"`), 'cold SSR should render the same actor in the page resource')
    assertNoTokens(initialHtml, 'the first cold SSR document')
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 30_000 })
    const coldCounts = countsAfter(start)
    const relevantRequests = diagnostics.requests.filter(request => request.path === '/admin/probe-first'
      || request.path.startsWith('/api/bff/admin/'))
    t.diagnostic(`cold request types ${JSON.stringify(relevantRequests)}; SSR read counts ${JSON.stringify(coldCounts)}`)
    assertCounts(coldCounts, { context: 1, users: 1 }, 'hydration after cold SSR should reuse the server payload')

    const documents = diagnostics.requests.filter(request => request.type === 'document'
      && request.method === 'GET' && request.path === '/admin/probe-first')
    assert.equal(documents.length, 1, 'the cold browser should make one protected document request')
    assert.equal(diagnostics.requests.filter(request => request.path.startsWith('/api/bff/admin/')).length, 0,
      'cold SSR hydration should not issue browser BFF reads')
    assert.deepEqual(diagnostics.pageErrors, [], 'cold hydration should not produce page errors')
    assertNoHydrationDiagnostics(diagnostics, 'cold hydration should not produce hydration warnings')
  } finally {
    await context.close()
  }
})

test('F5 independently performs one fresh SSR read per resource and hydrates cleanly', { timeout: 120_000 }, async (t) => {
  const context = await makeContext('admin', 'admin')
  try {
    const page = await context.newPage()
    const diagnostics = attachDiagnostics(page)
    const adminId = fixture('admin').id
    const initialResponse = await page.goto(new URL('/admin/probe-first', origin).href, {
      waitUntil: 'domcontentloaded',
      timeout: 90_000,
    })
    assert.equal(initialResponse?.status(), 200, 'the F5 control page should be admitted before reload')
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 30_000 })

    const reloadStart = countEvents().length
    const reloadResponse = await page.reload({ waitUntil: 'domcontentloaded', timeout: 90_000 })
    assert.equal(reloadResponse?.status(), 200, 'F5 should issue a fresh authorized SSR document')
    assertPrivateNoStore(reloadResponse, 'the F5 SSR document')
    const reloadHtml = await reloadResponse.text()
    check(reloadHtml.includes(`data-actor="${adminId}"`), 'F5 SSR should retain only this request’s admin context')
    check(reloadHtml.includes(`data-id="${adminId}"`), 'F5 SSR should retain this request’s admin resource')
    assertNoTokens(reloadHtml, 'the F5 SSR document')
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 30_000 })
    const reloadCounts = countsAfter(reloadStart)
    t.diagnostic(`F5 SSR read counts ${JSON.stringify(reloadCounts)}`)
    assertCounts(reloadCounts, { context: 1, users: 1 }, 'F5 should perform one context and one users read')
    assert.deepEqual(diagnostics.pageErrors, [], 'F5 hydration should not produce page errors')
    assertNoHydrationDiagnostics(diagnostics, 'F5 hydration should not produce hydration warnings')
  } finally {
    await context.close()
  }
})

test('focus during pending protected navigation does not compete with or abort route authorization', { timeout: 90_000 }, async () => {
  const context = await makeContext('admin', 'admin')
  try {
    const page = await context.newPage()
    const diagnostics = attachDiagnostics(page)
    await page.goto(new URL('/admin/probe-first', origin).href, { waitUntil: 'domcontentloaded', timeout: 60_000 })
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 20_000 })

    let release
    let resolveIntercepted
    const gate = new Promise(resolveGate => { release = resolveGate })
    const intercepted = new Promise(resolveSignal => { resolveIntercepted = resolveSignal })
    let contextRequests = 0
    await page.route('**/api/bff/admin/context', async (route) => {
      contextRequests++
      const response = await route.fetch()
      resolveIntercepted()
      await gate
      await route.fulfill({ response })
    })

    const start = countEvents().length
    try {
      await page.locator('#next').click()
      await waitForPromise(intercepted, 15_000, 'the route authorization context read was not intercepted')
      await page.evaluate(() => window.dispatchEvent(new Event('focus')))
      await page.waitForTimeout(250)
      assert.equal(contextRequests, 1, 'focus while route authorization is pending must not start a competing context read')
      release()
      await page.waitForURL(url => url.pathname === '/admin/probe-second', { timeout: 20_000 })
      await page.locator('#admin-probe-second #admitted[data-mounted="true"]').waitFor({ timeout: 20_000 })
      assert.equal(await page.locator('#admitted').getAttribute('data-id'), fixture('admin').id,
        'the intended navigation should complete with the authorized admin data')
      assertCounts(countsAfter(start), { context: 1, users: 1 },
        'focus during pending navigation should preserve the one intended authorization and resource read')
      assert.deepEqual(diagnostics.pageErrors, [], 'focus during protected navigation should not create page errors')
      assertNoHydrationDiagnostics(diagnostics, 'focus during protected navigation should not create hydration warnings')
    } finally {
      release()
      await page.unroute('**/api/bff/admin/context')
    }
  } finally {
    await context.close()
  }
})

test('client search preserves U+FEFF through Nuxt, BFF and Rust normalization', { timeout: 60_000 }, async () => {
  const context = await makeContext('admin', 'admin')
  try {
    const page = await context.newPage()
    const diagnostics = attachDiagnostics(page)
    const responsePromise = page.waitForResponse((response) => {
      const url = new URL(response.url())
      return url.pathname === '/api/bff/admin/users' && url.searchParams.get('search') === '\uFEFF'
    }, { timeout: 20_000 })
    await page.goto(new URL('/admin/probe-first', origin).href, { waitUntil: 'domcontentloaded', timeout: 60_000 })
    await page.locator('#admitted[data-mounted="true"]').waitFor({ timeout: 20_000 })
    const start = countEvents().length
    await page.locator('#feff-search').click()
    const response = await responsePromise
    assert.equal(response.status(), 200, 'the literal FEFF filter should reach the BFF successfully')
    const body = await response.json()
    check(isRecord(body) && body.total === 0 && Array.isArray(body.items) && body.items.length === 0,
      'Rust whitespace normalization should retain U+FEFF as a literal filter and return no fixture matches')
    await page.waitForFunction(() => document.querySelector('#admin-probe')?.getAttribute('data-settled-search') === '\uFEFF',
      null, { timeout: 20_000 })
    await page.locator('#admitted[data-total="0"][data-pending="false"]').waitFor({ timeout: 20_000 })
    assert.deepEqual(countsAfter(start), { context: 0, users: 1 },
      'the FEFF search should issue one client-side users read without reauthorizing the current route')
    assert.deepEqual(diagnostics.pageErrors, [], 'the FEFF search should not produce browser exceptions')
  } finally {
    await context.close()
  }
})

test('mismatched sealed profile and token identity fails closed on C01-C05', { timeout: 180_000 }, async (t) => {
  const routes = readCases.map(route => ({ ...route, path: routePath(route.name) }))

  await t.test('matching admin profile is the positive control for every route', async (t) => {
    for (const route of routes) {
      await t.test(route.name, async () => {
        const context = await makeContext('admin', 'admin')
        try {
          const result = await readJson(context, route.path)
          assert.equal(result.response.status(), 200, `${route.name} should accept the matching admin identity`)
          assertPrivateNoStore(result.response, `${route.name} response`)
          assertNoTokens(result.text, `${route.name} response`)
          adminControlMetadata.set(route.name, dtoMetadata(result.body, result.text))
          if (route.name === 'C01 context') {
            check(result.body.actor_user_id === fixture('admin').id, 'the positive context should identify the admin token actor')
          }
        } finally {
          await context.close()
        }
      })
    }
  })

  await t.test('admin tokens paired with an ordinary sealed profile are rejected independently on every route', async (t) => {
    check(fixture('admin').id !== fixture('user').id, 'the mismatch should use distinct admin and ordinary identities')
    for (const route of routes) {
      await t.test(route.name, async (t) => {
        const context = await makeContext('admin', 'user')
        try {
          const result = await readJson(context, route.path)
          assertNoTokens(result.text, `${route.name} mismatch response`)
          if (result.response.status() === 200) {
            const metadata = dtoMetadata(result.body, result.text)
            t.diagnostic(`mismatch DTO metadata for ${route.name} ${JSON.stringify(metadata)}`)
            assert.deepEqual(metadata, adminControlMetadata.get(route.name),
              `${route.name} mismatch response should have the same safe DTO shape as the authorized control`)
          }
          assert.equal(result.response.status(), 401, `${route.name} should reject the mismatched sealed identity`)
          check(isRecord(result.body), `${route.name} denial should use the JSON error contract`)
          assert.equal(result.body.statusMessage, 'SESSION_REVOKED', `${route.name} should identify the cookie/token identity mismatch`)
        } finally {
          await context.close()
        }
      })
    }
  })

  await t.test('ordinary valid user identity remains denied without session loss', async (t) => {
    for (const route of routes) {
      await t.test(route.name, async () => {
        const context = await makeContext('user', 'user')
        try {
          const result = await readJson(context, route.path)
          assert.equal(result.response.status(), 403, `${route.name} should deny a valid ordinary user`)
          check(isRecord(result.body), `${route.name} denial should use the JSON error contract`)
          assert.equal(result.body.statusMessage, 'ADMIN_FORBIDDEN', `${route.name} should preserve the ordinary denial contract`)
          assertNoTokens(result.text, `${route.name} ordinary denial`)
          await expectSessionProfile(context, fixture('user').id, `${route.name} ordinary denial`)
        } finally {
          await context.close()
        }
      })
    }
  })
})

test('concurrent valid SSR identities remain isolated', { timeout: 120_000 }, async (t) => {
  const admin = await makeContext('admin', 'admin')
  const support = await makeContext('support', 'support')
  try {
    const start = countEvents().length
    const [adminResponse, supportResponse] = await Promise.all([
      admin.request.get(new URL('/admin/probe-first', origin).href, { timeout: 60_000 }),
      support.request.get(new URL('/admin/probe-first', origin).href, { timeout: 60_000 }),
    ])
    assert.equal(adminResponse.status(), 200, 'the admin SSR request should be admitted')
    assert.equal(supportResponse.status(), 200, 'the support SSR request should be admitted')
    assertPrivateNoStore(adminResponse, 'admin SSR HTML')
    assertPrivateNoStore(supportResponse, 'support SSR HTML')
    const adminHtml = await adminResponse.text()
    const supportHtml = await supportResponse.text()
    const adminId = fixture('admin').id
    const supportId = fixture('support').id
    check(adminHtml.includes(`data-actor="${adminId}"`), 'admin SSR should serialize the admin token actor')
    check(supportHtml.includes(`data-actor="${supportId}"`), 'support SSR should serialize the support token actor')
    check(!adminHtml.includes(`data-actor="${supportId}"`), 'admin SSR should not serialize the support actor marker')
    check(!supportHtml.includes(`data-actor="${adminId}"`), 'support SSR should not serialize the admin actor marker')
    assertNoTokens(adminHtml, 'admin SSR HTML and payload')
    assertNoTokens(supportHtml, 'support SSR HTML and payload')
    assertCounts(countsAfter(start), { context: 2, users: 2 }, 'concurrent SSR should keep reads request-local')
    t.diagnostic(`concurrent SSR reads ${JSON.stringify(countsAfter(start))}`)
  } finally {
    await Promise.all([admin.close(), support.close()])
  }
})

test('mismatched SSR redirect chain clears session and withholds private content', { timeout: 90_000 }, async (t) => {
  const firstContext = await makeContext('admin', 'user')
  try {
    const response = await firstContext.request.get(new URL('/admin/probe-first', origin).href, {
      timeout: 30_000,
      maxRedirects: 0,
    })
    assert.equal(response.status(), 302, 'the first SSR response should redirect confirmed identity mismatch')
    const location = response.headers()['location']
    const locationUrl = typeof location === 'string' ? new URL(location, origin) : null
    const locationPath = locationUrl?.pathname ?? null
    t.diagnostic(`SSR mismatch first response status=${response.status()} locationPath=${locationPath ?? 'none'} sameOrigin=${locationUrl?.origin === origin}`)
    check(locationUrl?.origin === origin, 'the first response should redirect only within the pinned origin')
    check(locationPath === '/login' || locationPath === '/dashboard',
      'the first SSR redirect should go to login directly or use the optional dashboard transition')
    const html = await response.text()
    check(!html.includes('id="admitted"'), 'the first SSR response should withhold the protected view')
    check(!html.includes(`data-actor="${fixture('admin').id}"`), 'the first SSR response should omit the admitted admin marker')
    assertNoTokens(html, 'the first mismatched SSR response')
  } finally {
    await firstContext.close()
  }

  const context = await makeContext('admin', 'user')
  try {
    const page = await context.newPage()
    const redirects = []
    check((await context.cookies(origin)).some(cookie => cookie.name === cookieName || cookie.name.startsWith(`${cookieName}.`)),
      'the browser chain should begin with the sealed session cookie')
    page.on('response', response => {
      const fromUrl = new URL(response.url())
      const from = fromUrl.pathname
      if (response.status() < 300 || response.status() >= 400) return
      const location = response.headers()['location']
      const toUrl = typeof location === 'string' ? new URL(location, origin) : null
      redirects.push({
        status: response.status(),
        from,
        to: toUrl?.pathname ?? null,
        sameOrigin: fromUrl.origin === origin && toUrl?.origin === origin,
      })
    })
    const firstRedirectPromise = page.waitForResponse(response => {
      const url = new URL(response.url())
      return url.pathname === '/admin/probe-first' && response.status() >= 300 && response.status() < 400
    }, { timeout: 20_000 })
    let navigationError = null
    let terminalResponse = null
    try {
      terminalResponse = await page.goto(new URL('/admin/probe-first', origin).href, {
        waitUntil: 'domcontentloaded',
        timeout: 60_000,
      })
    } catch (error) {
      navigationError = String(error?.message ?? error).slice(0, 180)
    }
    let firstRedirect = null
    try {
      firstRedirect = await firstRedirectPromise
    } catch {
      // The redirect assertion below records the missing first response
    }
    const location = firstRedirect?.headers()['location']
    const firstLocationUrl = typeof location === 'string' ? new URL(location, origin) : null
    const firstLocationPath = firstLocationUrl?.pathname ?? null
    t.diagnostic(`SSR redirect chain ${JSON.stringify(redirects)}; first=${firstRedirect?.status() ?? 'none'} to=${firstLocationPath ?? 'none'}; terminal=${new URL(page.url()).pathname}; navigationError=${navigationError ? '[present]' : 'none'}`)

    await t.test('first SSR response redirects before rendering protected content', async () => {
      assert.ok(firstRedirect, 'confirmed session loss should produce a first SSR redirect')
      assert.equal(firstRedirect.status(), 302, 'confirmed session loss should redirect during SSR')
      check(firstLocationUrl?.origin === origin, 'the first browser redirect should remain within the pinned origin')
      check(firstLocationPath === '/login' || firstLocationPath === '/dashboard',
        'the first browser redirect should go directly to login or through the optional dashboard transition')
    })

    await t.test('redirect chain reaches a guest route without looping', () => {
      assert.equal(navigationError, null, 'the browser should complete the redirect chain without a loop')
      assert.ok(terminalResponse, 'the redirect chain should produce a terminal response')
      assert.equal(new URL(page.url()).pathname, '/login', 'the terminal browser route should be the guest login page')
      const targets = redirects.map(redirect => redirect.to).filter(Boolean)
      assert.equal(new Set(targets).size, targets.length, 'the redirect chain should not revisit a target path')
      check(redirects.every(redirect => redirect.sameOrigin), 'every redirect hop should remain within the pinned origin')
      const observedChain = redirects.map(({ status, from, to }) => ({ status, from, to }))
      const directLogin = [{ status: 302, from: '/admin/probe-first', to: '/login' }]
      const dashboardThenLogin = [
        { status: 302, from: '/admin/probe-first', to: '/dashboard' },
        { status: 302, from: '/dashboard', to: '/login' },
      ]
      check(JSON.stringify(observedChain) === JSON.stringify(directLogin)
        || JSON.stringify(observedChain) === JSON.stringify(dashboardThenLogin),
      'the SSR session-loss chain should use login directly or the optional dashboard hop only')
    })

    await t.test('session cleanup leaves the ordinary auth routes unauthenticated', async () => {
      const sessionCookies = await context.cookies(origin)
      check(!sessionCookies.some(cookie => cookie.name === cookieName || cookie.name.startsWith(`${cookieName}.`)),
        'SSR mismatch cleanup should remove the sealed Auth.js session cookie')
      const authSession = await readJson(context, '/api/auth/session')
      assert.equal(authSession.response.status(), 200, 'the ordinary Auth.js session route should remain available')
      check(isRecord(authSession.body) && !Object.hasOwn(authSession.body, 'user'),
        'the cleared Auth.js session should have no authenticated user')
      assertNoTokens(authSession.text, 'the cleared Auth.js session response')
      const authMe = await readJson(context, '/api/bff/auth/me')
      assert.equal(authMe.response.status(), 200, 'the ordinary BFF auth/me route should remain available')
      check(isRecord(authMe.body) && authMe.body.authenticated === false,
        'the BFF should confirm the cookie session has ended')
      assertNoTokens(authMe.text, 'the unauthenticated BFF auth/me response')
    })

    await t.test('terminal page contains no protected administrative data', async () => {
      const html = await page.content()
      check(!html.includes('id="admitted"'), 'the terminal guest page should not contain the protected view')
      check(!html.includes(`data-actor="${fixture('admin').id}"`), 'the terminal guest page should omit the admin actor marker')
      assertNoTokens(html, 'the terminal guest page')
    })
  } finally {
    await context.close()
  }
})
