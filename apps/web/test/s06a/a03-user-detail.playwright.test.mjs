import assert from 'node:assert/strict'
import { mkdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.S06A_A03_ORIGIN ?? 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = process.env.S06A_A03_SECRET_FILE ?? resolve(privateRoot, 's05a-test-key')
const cookieName = 'next-auth.session-token'
const screenshotRoot = process.env.S06A_A03_SCREENSHOT_DIR
  ? resolve(process.env.S06A_A03_SCREENSHOT_DIR)
  : null
const english = JSON.parse(readFileSync(resolve(webRoot, 'i18n/locales/en.json'), 'utf8'))
const spanish = JSON.parse(readFileSync(resolve(webRoot, 'i18n/locales/es.json'), 'utf8'))

let fixtures
let secret
let browser

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(value && typeof value === 'object', `The ${label} fixture must exist`)
  return value
}

async function makeContext(label, viewport = { width: 1440, height: 960 }) {
  const value = fixture(label)
  const token = await encode({
    secret,
    token: {
      user: { id: value.id, email: `${label}@s05a.test` },
      tokens: { accessToken: value.access, refreshToken: value.refresh },
    },
    maxAge: 3600,
  })
  const context = await browser.newContext({ viewport, reducedMotion: 'reduce' })
  await context.addCookies([{
    name: cookieName,
    value: token,
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

async function json(context, path, status = 200) {
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  assert.equal(response.status(), status, `${path} should return ${status}`)
  return { response, body: JSON.parse(text), text }
}

async function setPreferences(context, preferences) {
  const response = await context.request.patch(new URL('/api/bff/preferences', origin).href, {
    data: preferences,
    headers: { origin },
  })
  assert.equal(response.status(), 200, 'the real preferences BFF should save the test actor presentation settings')
}

async function captureDetail(page, fileName) {
  if (!screenshotRoot) return
  const email = await page.getByTestId('admin-user-detail-email').innerText()
  assert.match(email, /\.test$/i, 'screenshots may only contain synthetic .test account emails')
  mkdirSync(screenshotRoot, { recursive: true })
  await page.screenshot({
    path: resolve(screenshotRoot, fileName),
    fullPage: false,
    animations: 'disabled',
  })
}

function attachDiagnostics(page) {
  const diagnostics = { hydration: [], pageErrors: [] }
  page.on('pageerror', error => diagnostics.pageErrors.push(error.message.slice(0, 300)))
  page.on('console', message => {
    if (['error', 'warning'].includes(message.type()) && /hydration|hydrated|server rendered/i.test(message.text())) {
      diagnostics.hydration.push(message.text().slice(0, 300))
    }
  })
  return diagnostics
}

async function waitForHydration(page) {
  await page.waitForFunction(() => {
    const logout = document.querySelector('.nav-sidebar .nav-footer-button')
    return logout instanceof HTMLButtonElement && !logout.disabled
  })
}

async function openDetail(context, userId, query = '') {
  const page = await context.newPage()
  const diagnostics = attachDiagnostics(page)
  diagnostics.clientDetailRequests = []
  diagnostics.documents = []
  diagnostics.documentResponses = []
  page.on('response', response => {
    const request = response.request()
    if (request.isNavigationRequest() && request.frame() === page.mainFrame()) {
      diagnostics.documentResponses.push([response.status(), new URL(response.url()).search])
    }
  })
  page.on('request', request => {
    const pathname = new URL(request.url()).pathname
    if (request.isNavigationRequest() && request.frame() === page.mainFrame()) diagnostics.documents.push(pathname)
    if (/^\/api\/bff\/admin\/users\/[^/]+$/.test(pathname)) diagnostics.clientDetailRequests.push(pathname)
  })
  const response = await page.goto(`${origin}/admin/users/${userId}${query}`, {
    waitUntil: 'domcontentloaded',
    timeout: 30_000,
  })
  if (response?.status() === 200 || response?.status() === 404) await waitForHydration(page)
  return { page, diagnostics, response }
}

function assertClean(diagnostics, message) {
  assert.deepEqual(diagnostics.hydration, [], `${message} should not emit hydration warnings`)
  assert.deepEqual(diagnostics.pageErrors, [], `${message} should not throw in the browser`)
}

function expectedAccount(account, labels) {
  const verification = labels.admin.users.verification
  return {
    email: account.email,
    role: labels.admin.users.roles[account.assigned_role],
    status: labels.admin.users.statuses[account.status],
    verification: account.email_verified ? verification.verified : verification.unverified,
  }
}

async function assertDetail(page, account, labels, message) {
  const expected = expectedAccount(account, labels)
  for (const [field, value] of Object.entries(expected)) {
    assert.equal(await page.getByTestId(`admin-user-detail-${field}`).innerText(), value,
      `${message} should render the authorized C03 ${field}`)
  }
}

before(async () => {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/, 'Use the isolated loopback Web runtime')
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48, 'The isolated Nuxt harness should use an ephemeral Auth.js secret')
  for (const label of ['owner', 'admin', 'support', 'user']) fixture(label)
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('S06a-A03 scoped administrative user detail', { timeout: 180_000 }, async (t) => {
  await t.test('SSR detail matches C03 and list navigation preserves search and offset', async (t) => {
    const context = await makeContext('owner')
    t.after(() => context.close())
    const query = 'a02-page-'
    const list = (await json(context, `/api/bff/admin/users?search=${query}&limit=20&offset=20`)).body
    assert.ok(list.items.length > 0, 'the A02 synthetic search corpus should contain a second page')
    const account = list.items[0]
    const secondAccount = list.items[1]
    const detail = await json(context, `/api/bff/admin/users/${account.user_id}`)
    assert.equal(detail.body.user_id, account.user_id)
    assert.ok(Array.isArray(detail.body.available_actions), 'C03 should provide its authoritative action list')

    const detailPath = `/admin/users/${account.user_id}`
    const document = await context.request.get(`${origin}${detailPath}?search=${query}&offset=20`)
    assert.equal(document.status(), 200)
    const html = await document.text()
    const { page, response, diagnostics } = await openDetail(context, account.user_id, `?search=${query}&offset=20`)
    t.after(() => page.close())
    assert.equal(response?.status(), 200)
    assert.ok(html.includes(account.email), 'the authorized C03 account email should be present in SSR HTML')
    assert.match(document.headers()['cache-control'] ?? '', /private/i)
    assert.match(document.headers()['cache-control'] ?? '', /no-store/i)
    await page.getByTestId('admin-user-detail-page').waitFor()
    await assertDetail(page, detail.body, english, 'English SSR detail')
    await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))
    assert.deepEqual(diagnostics.clientDetailRequests, [], 'hydrating SSR detail should not issue a duplicate browser C03 request')
    assert.deepEqual(diagnostics.documents, [detailPath],
      'hydrating the SSR detail should not reload its document: ' + JSON.stringify(diagnostics.documentResponses))
    const accountHeader = page.getByTestId('admin-user-detail-page').locator(':scope > header')
    assert.deepEqual(await accountHeader.getByRole('button').allTextContents(), [english.admin.users.actions.refresh],
      'the account detail header should expose only its refresh control')
    assert.equal(await page.getByTestId('admin-user-detail-unavailable').count(), 0)
    const listLink = page.getByTestId('admin-user-detail-back')
    assert.equal(await listLink.getAttribute('href'), `/admin/users?search=${query}&offset=20`)
    await listLink.click()
    await page.waitForURL(`**/admin/users?search=${query}&offset=20`)
    await page.getByTestId('admin-users-page').waitFor()
    assert.deepEqual(diagnostics.documents, [detailPath], 'the breadcrumb should use client navigation')
    assert.equal(await page.getByTestId('admin-users-search').inputValue(), query)
    assert.equal((new URL(page.url()).searchParams.get('offset')), '20')
    const accountLink = page.getByRole('link', { name: account.email, exact: true })
    await page.keyboard.press('Tab')
    await accountLink.focus()
    assert.equal(await accountLink.evaluate(element => getComputedStyle(element).outlineWidth), '2px')
    await accountLink.press('Enter')
    await page.waitForURL(`**/admin/users/${account.user_id}?search=${query}&offset=20`)
    await page.getByTestId('admin-user-detail-email').waitFor()
    assert.deepEqual(diagnostics.documents, [detailPath], 'keyboard activation should use client navigation')
    let signalHeld
    let failHold
    let releaseRead
    let finishRead
    const held = new Promise((resolveHeld, rejectHeld) => { signalHeld = resolveHeld; failHold = rejectHeld })
    const release = new Promise(resolveRelease => { releaseRead = resolveRelease })
    const finished = new Promise(resolveFinished => { finishRead = resolveFinished })
    const firstApi = url => url.pathname === `/api/bff/admin/users/${account.user_id}`
    await page.route(firstApi, async (intercepted) => {
      try {
        const result = await intercepted.fetch({ timeout: 10_000 })
        signalHeld(result.status())
        await release
        await intercepted.fulfill({ response: result }).catch(() => {})
      } catch (error) {
        failHold(error)
      } finally {
        finishRead()
      }
    })
    t.after(() => releaseRead())
    await Promise.all([
      page.waitForRequest(request => firstApi(new URL(request.url())), { timeout: 10_000 }),
      page.getByTestId('admin-user-detail-refresh').click(),
    ])
    assert.equal(await held, 200)
    await page.getByTestId('admin-user-detail-loading').waitFor()
    const secondLink = page.getByRole('link', { name: secondAccount.email, exact: true })
    await page.getByTestId('admin-user-detail-back').click()
    await page.getByTestId('admin-users-page').waitFor()
    await secondLink.click()
    await page.waitForURL(`**/admin/users/${secondAccount.user_id}?search=${query}&offset=20`)
    releaseRead()
    await finished
    await assertDetail(page, (await json(context, `/api/bff/admin/users/${secondAccount.user_id}`)).body, english, 'Next account after same-app navigation')
    assert.deepEqual(diagnostics.documents, [detailPath], 'returning to the list and selecting another account must use client navigation')
    assertClean(diagnostics, 'Detail-to-list navigation')
  })

  await t.test('missing and out-of-scope accounts are indistinguishable and malformed ids fail closed', async (t) => {
    const context = await makeContext('admin')
    t.after(() => context.close())
    const missingId = '00000000-0000-4000-8000-000000000001'
    const ordinary = await makeContext('user')
    t.after(() => ordinary.close())
    assert.equal((await ordinary.request.get(`${origin}/admin/users/${missingId}`)).status(), 403)
    const inaccessibleId = fixture('owner').id
    const [missingApi, inaccessibleApi] = await Promise.all([
      json(context, `/api/bff/admin/users/${missingId}`, 404),
      json(context, `/api/bff/admin/users/${inaccessibleId}`, 404),
    ])
    assert.deepEqual(inaccessibleApi.body, missingApi.body,
      'C03 must return the same public response for missing and inaccessible users')

    const missing = await openDetail(context, missingId)
    t.after(() => missing.page.close())
    assert.equal(missing.response?.status(), 404)
    await missing.page.getByTestId('admin-user-detail-unavailable').waitFor()
    const inaccessible = await openDetail(context, inaccessibleId)
    t.after(() => inaccessible.page.close())
    assert.equal(inaccessible.response?.status(), 404)
    await inaccessible.page.getByTestId('admin-user-detail-unavailable').waitFor()
    const unavailableText = await missing.page.getByTestId('admin-user-detail-unavailable').innerText()
    assert.equal(await inaccessible.page.getByTestId('admin-user-detail-unavailable').innerText(), unavailableText)

    const malformed = await openDetail(context, 'not-a-uuid')
    t.after(() => malformed.page.close())
    assert.equal(malformed.response?.status(), 404, 'malformed ids should return the non-disclosing unavailable response')
    await malformed.page.getByTestId('admin-user-detail-unavailable').waitFor()
    assert.equal(await malformed.page.getByTestId('admin-user-detail-error').count(), 0)
    assert.equal(await malformed.page.getByTestId('admin-user-detail-unavailable').innerText(), unavailableText)
    for (const result of [missing, inaccessible, malformed]) assertClean(result.diagnostics, 'Unavailable detail')
  })

  await t.test('locales, themes, mobile focus, and retry after a detail transport error', async (t) => {
    const context = await makeContext('owner', { width: 390, height: 960 })
    t.after(async () => {
      await setPreferences(context, { locale: 'en', theme: 'light' })
      await context.close()
    })
    await setPreferences(context, { locale: 'en', theme: 'light' })
    const accounts = (await json(context, '/api/bff/admin/users?limit=100&offset=0')).body.items
    const account = accounts.find(item => item.assigned_role === 'support') ?? accounts[0]
    assert.ok(account)
    const route = `/admin/users/${account.user_id}`
    const { page, diagnostics } = await openDetail(context, account.user_id)
    t.after(() => page.close())
    await page.getByTestId('admin-user-detail-page').waitFor()
    await assertDetail(page, (await json(context, `/api/bff/admin/users/${account.user_id}`)).body, english, 'English detail')
    const mobileButton = page.getByRole('button', { name: 'Open navigation menu' })
    await mobileButton.click()
    const drawer = page.locator('.mobile-nav-drawer')
    await drawer.waitFor()
    assert.equal(await drawer.getByRole('link', { name: 'Users', exact: true }).count(), 1)
    await page.keyboard.press('Escape')
    await page.waitForFunction(() => !document.querySelector('.mobile-nav-drawer'))
    assert.equal(await mobileButton.evaluate(element => document.activeElement === element), true,
      'closing the mobile drawer should restore focus to its trigger')

    await captureDetail(page, 'a03-user-detail-light-mobile-390.png')

    await setPreferences(context, { locale: 'es', theme: 'dark' })
    await page.goto(`${origin}${route}`, { waitUntil: 'domcontentloaded' })
    await waitForHydration(page)
    await page.getByTestId('admin-user-detail-page').waitFor()
    await assertDetail(page, (await json(context, `/api/bff/admin/users/${account.user_id}`)).body, spanish, 'Spanish detail')
    assert.equal(await page.locator('.app-dashboard').evaluate(element =>
      getComputedStyle(element).backgroundColor), 'rgb(0, 0, 0)')
    await page.setViewportSize({ width: 1440, height: 960 })
    await captureDetail(page, 'a03-user-detail-dark-es-1440.png')

    let attempts = 0
    let releaseRetry
    let markRetry
    const retryIntercepted = new Promise(resolveIntercepted => { markRetry = resolveIntercepted })
    const retryGate = new Promise(resolveGate => { releaseRetry = resolveGate })
    const detailApi = url => url.pathname === `/api/bff/admin/users/${account.user_id}`
    await page.route(detailApi, async routeRequest => {
      attempts += 1
      if (attempts === 1) return routeRequest.abort('failed')
      markRetry(routeRequest)
      await retryGate
      await routeRequest.continue()
    })
    await Promise.all([
      page.waitForRequest(request => detailApi(new URL(request.url())), { timeout: 10_000 }),
      page.getByTestId('admin-user-detail-refresh').click(),
    ])
    await page.getByTestId('admin-user-detail-error').waitFor({ timeout: 20_000 })
    const retryClick = page.getByRole('button', { name: spanish.common.retry }).click()
    await retryIntercepted
    await page.getByTestId('admin-user-detail-loading').waitFor({ timeout: 10_000 })
    releaseRetry()
    await retryClick
    await page.getByTestId('admin-user-detail-email').waitFor({ timeout: 20_000 })
    assert.ok(attempts >= 2, 'retry should issue a fresh C03 request after a transport failure')
    await assertDetail(page, (await json(context, `/api/bff/admin/users/${account.user_id}`)).body, spanish, 'Recovered detail')
    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 960 })
      const bounds = await page.evaluate(() => ({
        viewport: document.documentElement.clientWidth,
        document: document.documentElement.scrollWidth,
        shell: document.querySelector('.app-dashboard')?.getBoundingClientRect().width ?? 0,
      }))
      assert.ok(bounds.document <= bounds.viewport + 1, `the detail page should not overflow at ${width}px`)
      assert.ok(bounds.shell <= width + 1, `the authenticated shell should fit ${width}px`)
    }
    assertClean(diagnostics, 'Detail retry and locale flow')
  })
})
