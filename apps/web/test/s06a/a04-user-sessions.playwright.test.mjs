import assert from 'node:assert/strict'
import { mkdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.S06A_A04_ORIGIN ?? 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = process.env.S06A_A04_SECRET_FILE ?? resolve(privateRoot, 's05a-test-key')
const screenshotRoot = process.env.S06A_A04_SCREENSHOT_DIR
  ? resolve(process.env.S06A_A04_SCREENSHOT_DIR)
  : null
const cookieName = 'next-auth.session-token'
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

async function readSessions(context, targetId, { offset = 0, limit = 20 } = {}, status = 200) {
  const path = `/api/bff/admin/users/${targetId}/sessions?limit=${limit}&offset=${offset}`
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  assert.equal(response.status(), status, `${path} should return ${status}`)
  return { response, body: JSON.parse(text), text }
}

function observe(page) {
  const state = { hydration: [], pageErrors: [], sessionRequests: [], detailRequests: [] }
  page.on('pageerror', error => state.pageErrors.push(error.message.slice(0, 300)))
  page.on('console', message => {
    if (['error', 'warning'].includes(message.type()) && /hydration|hydrated|server rendered/i.test(message.text())) {
      state.hydration.push(message.text().slice(0, 300))
    }
  })
  page.on('request', request => {
    const pathname = new URL(request.url()).pathname
    if (/^\/api\/bff\/admin\/users\/[^/]+\/sessions$/.test(pathname)) state.sessionRequests.push(pathname)
    if (/^\/api\/bff\/admin\/users\/[^/]+$/.test(pathname)) state.detailRequests.push(pathname)
  })
  return state
}

async function openSessions(context, targetId, query = '') {
  const page = await context.newPage()
  const diagnostics = observe(page)
  const response = await page.goto(`${origin}/admin/users/${targetId}${query}`, {
    waitUntil: 'domcontentloaded',
    timeout: 30_000,
  })
  return { page, diagnostics, response }
}

function assertClean(diagnostics, description) {
  assert.deepEqual(diagnostics.hydration, [], `${description} should not emit hydration warnings`)
  assert.deepEqual(diagnostics.pageErrors, [], `${description} should not throw browser errors`)
}

async function setPreferences(context, preferences) {
  const response = await context.request.patch(new URL('/api/bff/preferences', origin).href, {
    data: preferences,
    headers: { origin },
  })
  assert.equal(response.status(), 200, 'the real preferences BFF should persist synthetic actor settings')
}

async function capture(page, name) {
  if (!screenshotRoot) return
  mkdirSync(screenshotRoot, { recursive: true })
  const email = page.getByTestId('admin-user-detail-email')
  const text = await email.innerText()
  assert.match(text, /\.test$/i, 'screenshots may contain only synthetic .test account emails')
  await page.screenshot({
    path: resolve(screenshotRoot, name),
    fullPage: false,
    animations: 'disabled',
    mask: [email],
    maskColor: await page.locator('body').getAttribute('data-admin-theme') === 'dark' ? '#000000' : '#E4E4E4',
  })
}

async function sessionRows(page) {
  return page.getByTestId('admin-user-sessions-table').locator('tbody tr').all()
}

function translated(field, key, locale = english) {
  return locale.admin.users.sessions[field][key]
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48, 'the isolated browser harness should use an ephemeral Auth.js secret')
  for (const label of ['owner', 'admin', 'support', 'user']) fixture(label)
  assert.equal(typeof fixtures.sessionTargetId, 'string', 'the C04 target fixture id should be present')
  assert.equal(typeof fixtures.zeroSessionsTargetId, 'string', 'the empty C04 target fixture id should be present')
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('S06a-A04 minimized third-party session history', { timeout: 180_000 }, async (t) => {
  await t.test('SSR, C04 ordering, nullable activity, independent paging and refresh', async (t) => {
    const context = await makeContext('owner')
    t.after(async () => {
      await setPreferences(context, { locale: 'en', theme: 'light' })
      await context.close()
    })
    await setPreferences(context, { locale: 'en', theme: 'light' })
    const targetId = fixtures.sessionTargetId
    const first = await readSessions(context, targetId)
    assert.equal(first.body.limit, 20)
    assert.equal(first.body.offset, 0)
    assert.equal(first.body.items.length, 20)
    assert.equal(first.body.has_more, true)
    assert.deepEqual(Object.keys(first.body).sort(), ['has_more', 'items', 'limit', 'offset'])
    assert.ok(first.body.items.some(item => item.last_seen_at === null), 'C04 fixture should include nullable activity times')
    assert.ok(first.body.items.every(item => item.state === 'active'),
      'the newest C04 page should match the deterministic active-only page-one fixture')
    assert.ok(first.body.items.some(item => item.device_category === 'unknown'))
    for (const item of first.body.items) {
      assert.deepEqual(Object.keys(item).sort(), ['created_at', 'device_category', 'expires_at', 'last_seen_at', 'state'])
    }
    const adminContext = await makeContext('admin')
    t.after(() => adminContext.close())
    const adminPage = await readSessions(adminContext, targetId)
    assert.deepEqual(adminPage.body, first.body, 'Admin should receive the same minimized C04 presentation')
    const supportContext = await makeContext('support')
    t.after(() => supportContext.close())
    const supportPage = await readSessions(supportContext, targetId)
    assert.deepEqual(supportPage.body, first.body, 'Support should receive the same minimized C04 presentation')

    const { page, response, diagnostics } = await openSessions(context, targetId)
    t.after(() => page.close())
    assert.equal(response?.status(), 200)
    assert.match(response.headers()['cache-control'] ?? '', /private/i)
    assert.match(response.headers()['cache-control'] ?? '', /no-store/i)
    const html = await response.text()
    for (const sensitive of [secret, fixture('owner').access, fixture('owner').refresh, ...fixtures.targetSessionIds]) {
      assert.ok(!html.includes(sensitive), 'C04 SSR must not serialize credentials or private session identifiers')
      assert.ok(!first.text.includes(sensitive), 'C04 JSON must omit credentials and private session identifiers')
    }
    for (const privateField of ['management_id', 'user_agent', 'ip_address', 'access_token', 'refresh_token']) {
      assert.ok(!html.includes(privateField), `C04 SSR must omit ${privateField}`)
      assert.ok(!first.text.includes(privateField), `C04 JSON must omit ${privateField}`)
    }
    await page.getByTestId('admin-user-sessions').waitFor()
    await page.getByTestId('admin-user-sessions-table').waitFor()
    assert.equal(await page.locator('.app-dashboard').evaluate(element =>
      getComputedStyle(element).backgroundColor), 'rgb(232, 232, 232)')
    await capture(page, 'a04-user-sessions-light-en-desktop-1440.png')
    await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))
    assert.deepEqual(diagnostics.sessionRequests, [], 'hydrating C04 SSR should not issue a duplicate browser session read')
    const rows = await sessionRows(page)
    assert.equal(rows.length, 20)
    assert.equal(await page.getByTestId('admin-user-sessions').getByRole('button', { name: /revoke/i }).count(), 0,
      'S06a C04 remains read-only and must not offer session mutation controls')
    for (const [index, row] of rows.entries()) {
      const item = first.body.items[index]
      const cells = row.locator('td')
      assert.equal(await cells.nth(0).innerText(), translated('devices', item.device_category))
      assert.equal(await cells.nth(1).innerText(), translated('states', item.state))
      assert.equal(await cells.nth(2).locator('time').getAttribute('datetime'), item.created_at,
        `session row ${index + 1} should preserve C04 fixed creation ordering`)
      const lastSeen = cells.nth(3).locator('time')
      if (item.last_seen_at === null) {
        assert.equal(await lastSeen.count(), 0)
        assert.equal(await cells.nth(3).innerText(), english.admin.users.sessions.neverSeen)
      } else assert.equal(await lastSeen.getAttribute('datetime'), item.last_seen_at)
      assert.equal(await cells.nth(4).locator('time').getAttribute('datetime'), item.expires_at)
    }
    assert.match(await page.getByTestId('admin-user-detail-email').innerText(), /\.test$/i,
      'the account identity visible with C04 data should be synthetic')

    const nextResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === `/api/bff/admin/users/${targetId}/sessions`
        && url.searchParams.get('offset') === '20'
        && url.searchParams.get('limit') === '20'
    })
    await page.getByTestId('admin-user-sessions-next').click()
    assert.equal((await nextResponse).status(), 200)
    const second = await readSessions(context, targetId, { offset: 20 })
    assert.equal(second.body.offset, 20)
    assert.equal(second.body.has_more, false)
    assert.ok(second.body.items.some(item => item.state === 'revoked'))
    assert.ok(second.body.items.filter(item => Date.parse(item.expires_at) <= Date.now()).length >= 3,
      'an expired timestamp should remain visible through C04 without inventing another session state')
    const secondRows = await sessionRows(page)
    assert.equal(secondRows.length, second.body.items.length)
    assert.ok(second.body.items.length > 0)
    for (const [index, row] of secondRows.entries()) {
      const item = second.body.items[index]
      const cells = row.locator('td')
      assert.equal(await cells.nth(0).innerText(), translated('devices', item.device_category))
      assert.equal(await cells.nth(1).innerText(), translated('states', item.state))
      assert.equal(await cells.nth(2).locator('time').getAttribute('datetime'), item.created_at)
      const lastSeen = cells.nth(3).locator('time')
      if (item.last_seen_at === null) {
        assert.equal(await lastSeen.count(), 0)
        assert.equal(await cells.nth(3).innerText(), english.admin.users.sessions.neverSeen)
      } else assert.equal(await lastSeen.getAttribute('datetime'), item.last_seen_at)
      assert.equal(await cells.nth(4).locator('time').getAttribute('datetime'), item.expires_at)
    }
    assert.equal(await page.getByTestId('admin-user-sessions-next').isDisabled(), true)
    const previousResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === `/api/bff/admin/users/${targetId}/sessions`
        && url.searchParams.get('offset') === '0'
    })
    await page.getByTestId('admin-user-sessions-previous').click()
    assert.equal((await previousResponse).status(), 200)
    await page.getByTestId('admin-user-sessions-table').waitFor()
    assert.equal(new URL(page.url()).searchParams.get('offset') ?? '0', '0')

    const oldPageDates = await Promise.all((await sessionRows(page)).map(row =>
      row.locator('td').nth(2).locator('time').getAttribute('datetime')))
    const c04CountBeforeProfileRefresh = diagnostics.sessionRequests.length
    const profileEmail = await page.getByTestId('admin-user-detail-email').innerText()
    const profileRefreshResponse = page.waitForResponse(result => {
      const path = new URL(result.url()).pathname
      return path === `/api/bff/admin/users/${targetId}`
    })
    await page.getByTestId('admin-user-detail-refresh').click()
    assert.equal((await profileRefreshResponse).status(), 200)
    assert.equal(await page.getByTestId('admin-user-detail-email').innerText(), profileEmail,
      'refreshing C03 should retain the selected account')
    const afterProfileRefreshDates = await Promise.all((await sessionRows(page)).map(row =>
      row.locator('td').nth(2).locator('time').getAttribute('datetime')))
    assert.deepEqual(afterProfileRefreshDates, oldPageDates,
      'a C03 profile refresh should preserve the independently loaded C04 rows')
    assert.equal(diagnostics.sessionRequests.length, c04CountBeforeProfileRefresh,
      'refreshing C03 must not refetch the independently owned C04 resource')

    let heldRoute
    let releaseRoute
    let markFinished
    const heldFinished = new Promise(resolveFinished => { markFinished = resolveFinished })
    const intercepted = new Promise(resolveIntercepted => { heldRoute = resolveIntercepted })
    const gate = new Promise(resolveGate => { releaseRoute = resolveGate })
    await page.route(`**/api/bff/admin/users/${targetId}/sessions*`, async route => {
      const response = await route.fetch()
      heldRoute(route)
      await gate
      try {
        await route.fulfill({ response })
      } finally {
        markFinished()
      }
    })
    const c03CountBeforeSessionRefresh = diagnostics.detailRequests.length
    const refresh = page.getByTestId('admin-user-sessions-refresh').click()
    await Promise.race([intercepted, page.waitForTimeout(15_000).then(() => {
      throw new Error('C04 refresh request did not reach the controlled gate')
    })])
    await page.getByTestId('admin-user-sessions-loading').waitFor()
    assert.equal(await page.getByTestId('admin-user-detail-email').innerText(), profileEmail)
    assert.equal(diagnostics.detailRequests.length, c03CountBeforeSessionRefresh,
      'refreshing C04 must leave the selected C03 resource intact')

    const allAccountsResponse = await context.request.get(new URL('/api/bff/admin/users?limit=100&offset=0', origin).href)
    assert.equal(allAccountsResponse.status(), 200)
    const allAccounts = (await allAccountsResponse.json()).items
    const emptyAccount = allAccounts.find(item => item.user_id === fixtures.zeroSessionsTargetId)
    assert.ok(emptyAccount, 'the synthetic zero-session account should be in the Owner scope')
    await page.getByTestId('admin-user-detail-back').click()
    await page.getByTestId('admin-users-page').waitFor()
    await page.getByRole('link', { name: emptyAccount.email, exact: true }).click()
    await page.waitForURL(`**/admin/users/${emptyAccount.user_id}`)
    await page.getByTestId('admin-user-detail-email').waitFor()
    await page.getByTestId('admin-user-sessions-empty').waitFor()
    releaseRoute()
    await Promise.all([refresh, heldFinished])
    await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))
    assert.equal(await page.getByTestId('admin-user-sessions-table').count(), 0,
      'late data for the previous target must not appear after navigating to a different account')
    assertClean(diagnostics, 'C04 SSR, pagination, and refresh')
  })

  await t.test('authorized empty, stale target, denial, error retry, locale, theme and responsive views', async (t) => {
    const context = await makeContext('owner', { width: 390, height: 960 })
    t.after(async () => {
      await setPreferences(context, { locale: 'en', theme: 'light' })
      await context.close()
    })
    const targetId = fixtures.zeroSessionsTargetId
    const emptyApi = await readSessions(context, targetId)
    assert.deepEqual(emptyApi.body.items, [])
    assert.equal(emptyApi.body.has_more, false)
    const empty = await openSessions(context, targetId)
    t.after(() => empty.page.close())
    await empty.page.getByTestId('admin-user-sessions-empty').waitFor()
    assert.equal(await empty.page.getByTestId('admin-user-sessions-error').count(), 0)

    const denied = await makeContext('user')
    t.after(() => denied.close())
    await readSessions(denied, targetId, {}, 403)
    const deniedPage = await openSessions(denied, targetId)
    t.after(() => deniedPage.page.close())
    assert.equal(deniedPage.response?.status(), 403)
    assert.equal(await deniedPage.page.getByTestId('admin-user-sessions').count(), 0)

    await setPreferences(context, { locale: 'es', theme: 'dark' })
    const detailTarget = fixtures.sessionTargetId
    const spanishSessions = await readSessions(context, detailTarget)
    const { page, diagnostics } = await openSessions(context, detailTarget)
    t.after(() => page.close())
    await page.getByTestId('admin-user-sessions').waitFor()
    await page.getByTestId('admin-user-sessions-cards').waitFor()
    const firstCard = page.getByTestId('admin-user-sessions-cards').locator('article').first()
    const cardFields = firstCard.locator('dl > div')
    const firstSpanishSession = spanishSessions.body.items[0]
    assert.equal(await cardFields.nth(0).locator('dd').innerText(), translated('devices', firstSpanishSession.device_category, spanish))
    assert.equal(await cardFields.nth(1).locator('dd').innerText(), translated('states', firstSpanishSession.state, spanish))
    assert.equal(await cardFields.nth(2).locator('time').getAttribute('datetime'), firstSpanishSession.created_at)
    if (firstSpanishSession.last_seen_at === null) {
      assert.equal(await cardFields.nth(3).locator('dd').innerText(), spanish.admin.users.sessions.neverSeen)
    } else assert.equal(await cardFields.nth(3).locator('time').getAttribute('datetime'), firstSpanishSession.last_seen_at)
    assert.equal(await cardFields.nth(4).locator('time').getAttribute('datetime'), firstSpanishSession.expires_at)
    await page.getByTestId('admin-user-sessions').scrollIntoViewIfNeeded()
    await capture(page, 'a04-user-sessions-dark-es-mobile-390.png')
    assert.equal(await page.locator('.app-dashboard').evaluate(element =>
      getComputedStyle(element).backgroundColor), 'rgb(0, 0, 0)')
    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 960 })
      const bounds = await page.evaluate(() => ({ viewport: document.documentElement.clientWidth, document: document.documentElement.scrollWidth }))
      assert.ok(bounds.document <= bounds.viewport + 1, `session history should not overflow at ${width}px`)
      if (width === 1440) {
        await page.getByTestId('admin-user-sessions-table').waitFor()
        await page.getByTestId('admin-user-sessions').evaluate(element => element.scrollIntoView({ block: 'start' }))
        await capture(page, 'a04-user-sessions-dark-es-desktop-1440.png')
      } else {
        await page.getByTestId('admin-user-sessions-cards').waitFor()
        assert.equal(await page.getByTestId('admin-user-sessions-table').isVisible(), false)
      }
    }
    await page.setViewportSize({ width: 390, height: 960 })
    await page.getByTestId('admin-user-sessions-cards').waitFor()

    let requestCount = 0
    let releaseFailure
    let markFailure
    const failureIntercepted = new Promise(resolveIntercepted => { markFailure = resolveIntercepted })
    const failureGate = new Promise(resolveGate => { releaseFailure = resolveGate })
    await page.route(`**/api/bff/admin/users/${detailTarget}/sessions*`, async route => {
      requestCount += 1
      if (requestCount === 1) {
        markFailure(route)
        await failureGate
        return route.abort('failed')
      }
      await route.continue()
    })
    const firstRefresh = page.getByTestId('admin-user-sessions-refresh').click()
    await Promise.race([failureIntercepted, page.waitForTimeout(15_000).then(() => {
      throw new Error('C04 error request did not reach the controlled gate')
    })])
    await page.getByTestId('admin-user-sessions-loading').waitFor()
    releaseFailure()
    await firstRefresh
    await page.getByTestId('admin-user-sessions-error').waitFor({ timeout: 20_000 })
    await page.getByRole('button', { name: spanish.common.retry }).click()
    await page.getByTestId('admin-user-sessions-cards').waitFor({ timeout: 20_000 })
    assert.ok(requestCount >= 2, 'retry should issue a fresh C04 read after transport failure')
    assertClean(diagnostics, 'C04 retry and responsive view')
  })
})
