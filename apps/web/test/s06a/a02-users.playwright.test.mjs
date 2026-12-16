import assert from 'node:assert/strict'
import { mkdirSync, readFileSync } from 'node:fs'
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
const screenshotRoot = process.env.S06A_A02_SCREENSHOT_DIR
  ? resolve(process.env.S06A_A02_SCREENSHOT_DIR)
  : null
const cookieName = 'next-auth.session-token'

let fixtures
let secret
let browser

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(value && typeof value === 'object', `The ${label} fixture must exist`)
  assert.equal(typeof value.id, 'string')
  assert.equal(typeof value.access, 'string')
  assert.equal(typeof value.refresh, 'string')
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

async function expectJson(context, path, expectedStatus = 200) {
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  assert.equal(response.status(), expectedStatus, `${path} should return ${expectedStatus}`)
  return { response, body: JSON.parse(text), text }
}

async function openUsers(context) {
  const page = await context.newPage()
  const diagnostics = { errors: [], hydration: [], pageErrors: [], clientUserListRequests: [] }
  page.on('console', (message) => {
    if (!['error', 'warning', 'warn'].includes(message.type())) return
    const value = message.text().slice(0, 300)
    diagnostics.errors.push(value)
    if (/hydration|hydrated|server rendered/i.test(value)) diagnostics.hydration.push(value)
  })
  page.on('pageerror', error => diagnostics.pageErrors.push(error.message.slice(0, 300)))
  page.on('request', (request) => {
    const url = new URL(request.url())
    if (url.pathname === '/api/bff/admin/users') diagnostics.clientUserListRequests.push(url.pathname)
  })
  const response = await page.goto(new URL('/admin/users', origin).href, {
    waitUntil: 'domcontentloaded',
    timeout: 30_000,
  })
  assert.equal(response?.status(), 200, 'the registered production users page should load')
  await page.getByTestId('admin-users-page').waitFor({ timeout: 20_000 })
  await page.locator('body[data-admin-theme]').waitFor({ state: 'attached', timeout: 10_000 })
  await page.waitForFunction(() => {
    const body = document.body
    const footerButton = document.querySelector('.nav-sidebar .nav-footer-button')
    return body?.hasAttribute('data-admin-theme') === true
      && footerButton instanceof HTMLButtonElement
      && !footerButton.disabled
  }, null, { timeout: 20_000 })
  await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))
  assert.deepEqual(diagnostics.clientUserListRequests, [], 'hydrating the SSR C02 page should not issue a duplicate browser list request')
  return { page, response, diagnostics }
}

async function readRows(page) {
  const rows = page.getByTestId('admin-users-table').locator('tbody tr')
  return rows.allTextContents()
}

async function readEmailCells(page) {
  const rows = await page.getByTestId('admin-users-table').locator('tbody tr').all()
  return Promise.all(rows.map(async row => (await row.locator('td').nth(0).innerText()).replace(/\s+/g, ' ').trim()))
}

function waitForUsersResponse(page, { search, offset }) {
  return page.waitForResponse((response) => {
    const url = new URL(response.url())
    return url.pathname === '/api/bff/admin/users'
      && (url.searchParams.get('search') ?? '') === search
      && url.searchParams.get('limit') === '20'
      && url.searchParams.get('offset') === String(offset)
  }, { timeout: 20_000 })
}

const englishTranslations = JSON.parse(readFileSync(resolve(webRoot, 'i18n/locales/en.json'), 'utf8'))
const spanishTranslations = JSON.parse(readFileSync(resolve(webRoot, 'i18n/locales/es.json'), 'utf8'))

function expectedCells(account, locale = englishTranslations) {
  const labels = locale.admin.users
  const verification = labels.verification
  const verificationLabel = account.email_verified
    ? verification.verified ?? verification.yes
    : verification.unverified ?? verification.no
  return [
    account.email,
    labels.roles[account.assigned_role],
    labels.statuses[account.status],
    verificationLabel,
  ].map(value => String(value).replace(/\s+/g, ' ').trim())
}

async function assertRenderedAccounts(page, accounts, message, locale = englishTranslations) {
  const rows = await page.getByTestId('admin-users-table').locator('tbody tr').all()
  assert.equal(rows.length, accounts.length, `${message} should render every returned account row`)
  for (const [index, row] of rows.entries()) {
    const cells = (await row.locator('td').allInnerTexts()).map(value => value.replace(/\s+/g, ' ').trim())
    assert.deepEqual(cells, expectedCells(accounts[index], locale), `${message} row ${index + 1} should render email, role, status and verification from C02`)
  }
}

function assertNoHydrationErrors(diagnostics, message) {
  assert.deepEqual(diagnostics.hydration, [], `${message} should not report hydration errors`)
  assert.deepEqual(diagnostics.pageErrors, [], `${message} should not produce uncaught browser errors`)
}

async function captureScreenshot(page, fileName) {
  if (!screenshotRoot) return
  const emailCells = await page.getByTestId('admin-users-table').locator('tbody tr td:first-child').all()
  const maskColor = await page.locator('body').getAttribute('data-admin-theme') === 'dark' ? '#000000' : '#E4E4E4'
  await page.screenshot({
    path: resolve(screenshotRoot, fileName),
    fullPage: false,
    animations: 'disabled',
    mask: emailCells,
    maskColor,
  })
}

before(async () => {
  assert.ok(resolve(webRoot, 'test/s06a').startsWith(resolve(repositoryRoot, 'apps/web')))
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48, 'The isolated Nuxt harness should use an ephemeral Auth.js secret')
  for (const label of ['owner', 'admin', 'support', 'user']) fixture(label)
  if (screenshotRoot) mkdirSync(screenshotRoot, { recursive: true })
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('H01 discovers Users from the ordinary shell for all assured administrative roles', { timeout: 120_000 }, async (t) => {
  for (const [label, source, viewport] of [
    ['owner', '/dashboard', { width: 1440, height: 960 }],
    ['admin', '/profile/settings', { width: 1440, height: 960 }],
    ['support', '/dashboard', { width: 390, height: 844 }],
    ['user', '/profile/settings', { width: 1440, height: 960 }],
  ]) {
    const context = await makeContext(label, viewport)
    t.after(() => context.close())
    const page = await context.newPage()
    const diagnostics = { hydration: [], pageErrors: [] }
    page.on('pageerror', error => diagnostics.pageErrors.push(error.message.slice(0, 300)))
    page.on('console', (message) => {
      if (/hydration|hydrated|server rendered/i.test(message.text())) {
        diagnostics.hydration.push(message.text().slice(0, 300))
      }
    })
    const isContextRead = response => new URL(response.url()).pathname === '/api/bff/admin/context'
    const discovery = page.waitForResponse(isContextRead)
    const documentResponse = await page.goto(new URL(source, origin).href, { waitUntil: 'domcontentloaded' })
    assert.equal(documentResponse.status(), 200, `${label} should receive the ordinary authenticated document`)
    const html = await documentResponse.text()
    assert.match(html, /class="[^"]*app-dashboard/)
    assert.doesNotMatch(html, /data-admin-theme=|href="\/admin\/users"/)
    const capabilities = await discovery
    assert.equal(capabilities.status(), label === 'user' ? 403 : 200)
    const capabilityBody = await capabilities.json()
    assert.equal(await page.locator('body').getAttribute('data-admin-theme'), null)
    await expectJson(context, '/api/bff/profile')
    await expectJson(context, '/api/bff/preferences')
    if (viewport.width < 1200) {
      await page.getByRole('button', { name: 'Open navigation menu' }).click()
      await page.locator('.mobile-nav-drawer').waitFor()
    }
    const link = page.getByRole('link', { name: /^(Users|Usuarios)$/ })
    if (label === 'user') {
      assert.equal(capabilityBody.actor_user_id, undefined)
      await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))
      assert.equal(await link.count(), 0, 'User should have no link after Rust denied C01')
      assert.equal((await expectJson(context, '/api/bff/auth/me')).body.user.id, fixture(label).id)
    } else {
      assert.equal(capabilityBody.actor_user_id, fixture(label).id)
      assert.ok(capabilityBody.capabilities.includes('list_users'))
      await link.waitFor()
      assert.equal(await link.getAttribute('href'), '/admin/users')
      const admission = page.waitForResponse(isContextRead)
      await link.click()
      assert.equal((await admission).status(), 200, 'the protected transition should re-check C01')
      await page.waitForURL('**/admin/users')
      await page.getByTestId('admin-users-table').waitFor()
      assert.notEqual(await page.locator('body').getAttribute('data-admin-theme'), null)
    }
    assertNoHydrationErrors(diagnostics, `${label} ordinary shell and navigation`)
  }
})

test('S06a-A02 production administrative users experience', { timeout: 180_000 }, async (t) => {
  await t.test('admitted roles reach the production list and ordinary/guest sessions remain denied', async (t) => {
    const owner = await makeContext('owner')
    const admin = await makeContext('admin')
    const support = await makeContext('support')
    const user = await makeContext('user')
    const guest = await browser.newContext()
    t.after(async () => Promise.all([owner.close(), admin.close(), support.close(), user.close(), guest.close()]))

    for (const [label, context] of [['owner', owner], ['admin', admin], ['support', support]]) {
      const scoped = await expectJson(context, '/api/bff/admin/users?limit=100&offset=0')
      const permittedRoles = label === 'owner' ? ['user', 'support', 'admin'] : label === 'admin' ? ['user', 'support'] : ['user']
      assert.ok(scoped.body.items.every(item => permittedRoles.includes(item.assigned_role)),
        `${label} C02 results should remain within the Rust-authorized role scope`)
      const redirect = await context.request.get(new URL('/admin', origin).href, { maxRedirects: 0 })
      assert.ok([301, 302, 303, 307, 308].includes(redirect.status()), `${label} /admin should redirect`)
      assert.match(redirect.headers().location ?? '', /\/admin\/users(?:\?|$)/, `${label} should land at the implemented users route`)
      const { page } = await openUsers(context)
      t.after(() => page.close())
      await page.getByTestId('admin-users-table').waitFor()
      const usersLink = page.getByRole('link', { name: /^(Users|Usuarios)$/ })
      await usersLink.waitFor()
      assert.equal(await usersLink.getAttribute('aria-current'), 'page', `${label} should see Users as the active navigation entry`)
    }

    const userRedirect = await user.request.get(new URL('/admin', origin).href, { maxRedirects: 0 })
    assert.equal(userRedirect.status(), 403, 'an ordinary authenticated User should be denied the administrative redirect')
    const userAdmin = await user.request.get(new URL('/api/bff/admin/context', origin).href)
    assert.equal(userAdmin.status(), 403, 'C01 should deny ordinary User admission')
    const ordinaryAuth = await user.request.get(new URL('/api/bff/auth/me', origin).href)
    assert.equal(ordinaryAuth.status(), 200, 'administrative denial should preserve ordinary authentication')
    assert.equal((await ordinaryAuth.json()).user.id, fixture('user').id)
    const ordinaryPage = await user.newPage()
    const ordinaryDiagnostics = { authMeRequests: 0 }
    ordinaryPage.on('request', request => {
      if (new URL(request.url()).pathname === '/api/bff/auth/me') ordinaryDiagnostics.authMeRequests += 1
    })
    const ordinaryDiscovery = ordinaryPage.waitForResponse(response =>
      new URL(response.url()).pathname === '/api/bff/admin/context')
    await ordinaryPage.goto(new URL('/dashboard', origin).href, { waitUntil: 'domcontentloaded' })
    await ordinaryPage.locator('.app-panel > [data-slot="body"]')
      .getByRole('heading', { name: 'Dashboard', level: 1, exact: true }).waitFor()
    await ordinaryPage.waitForFunction(() => document.querySelector('.nav-sidebar') !== null)
    assert.equal((await ordinaryDiscovery).status(), 403, 'Rust should deny dashboard discovery for User')
    assert.equal(await ordinaryPage.getByRole('link', { name: /^(Users|Usuarios)$/ }).count(), 0,
      'ordinary authenticated pages should not expose administrative navigation')
    assert.ok(ordinaryDiagnostics.authMeRequests <= 1,
      'ordinary capability discovery should use at most one authenticated identity read')
    assert.equal(await ordinaryPage.locator('body').getAttribute('data-admin-theme'), null,
      'ordinary authenticated pages should retain the non-administrative theme')

    const guestAdmission = await guest.request.get(new URL('/api/bff/admin/context', origin).href)
    assert.equal(guestAdmission.status(), 401, 'a guest should be denied C01 admission')
    const guestPage = await guest.newPage()
    await guestPage.goto(new URL('/admin', origin).href, { waitUntil: 'domcontentloaded' })
    await guestPage.waitForURL('**/login')
    assert.equal(await guestPage.getByTestId('admin-users-page').count(), 0)
  })

  await t.test('SSR and hydration use the real C02 page of 20 rows and preserve Rust ordering and totals', async (t) => {
    const context = await makeContext('admin')
    t.after(() => context.close())
    const expected = await expectJson(context, '/api/bff/admin/users?limit=100&offset=0')
    assert.equal(expected.body.limit, 100)
    assert.ok(expected.body.total >= expected.body.items.length)
    const { page, response, diagnostics } = await openUsers(context)
    t.after(() => page.close())
    const html = await response.text()
    const expectedFirstPage = expected.body.items.slice(0, 20)
    const cacheControl = response.headers()['cache-control'] ?? ''
    assert.match(cacheControl, /private/i, 'the authenticated SSR document should be private')
    assert.match(cacheControl, /no-store/i, 'the authenticated SSR document should not be stored')
    for (const sensitive of [secret, fixture('admin').access, fixture('admin').refresh]) {
      assert.ok(!html.includes(sensitive), 'the SSR document must not contain session material')
    }
    assert.ok(html.includes(expectedFirstPage[0]?.email ?? ''), 'the SSR document should contain the actual first authorized account')
    const table = page.getByTestId('admin-users-table')
    const headers = (await table.locator('thead').innerText()).toLowerCase()
    for (const field of ['email', 'role', 'status', 'verification']) assert.ok(headers.includes(field), `the table should expose the ${field} column`)
    const rows = await readRows(page)
    assert.equal(rows.length, Math.min(expected.body.total, 20), 'the list should default to exactly 20 rows or the authorized remainder')
    assert.deepEqual(await readEmailCells(page), expectedFirstPage.map(item => item.email), 'the UI should preserve the actual Rust fixed ordering')
    assert.ok(expectedFirstPage.some(item => item.status !== 'active'), 'the first page should include a non-active seeded status')
    assert.ok(expectedFirstPage.some(item => item.email_verified === false), 'the first page should include an unverified seeded account')
    await assertRenderedAccounts(page, expectedFirstPage, 'the initial C02 page')
    const pagination = page.getByTestId('admin-users-pagination')
    await pagination.waitFor()
    assert.match(await pagination.innerText(), new RegExp(`(?:^|\\D)${expected.body.total}(?:\\D|$)`))
    assertNoHydrationErrors(diagnostics, 'the hydrated production list')
  })

  await t.test('email search and pagination request server pages and maintain authorized totals', async (t) => {
    const context = await makeContext('admin')
    t.after(() => context.close())
    const allUsers = (await expectJson(context, '/api/bff/admin/users?limit=100&offset=0')).body
    assert.ok(allUsers.items.length > 0, 'the authorized test fixture should include account rows')
    const searchValue = 'a02-page-'
    const expectedSearch = await expectJson(context, `/api/bff/admin/users?search=${encodeURIComponent(searchValue)}&limit=100&offset=0`)
    assert.ok(expectedSearch.body.total > 20, 'the deterministic search corpus should span multiple pages')
    const { page } = await openUsers(context)
    t.after(() => page.close())
    const listRequests = []
    page.on('request', request => {
      const url = new URL(request.url())
      if (url.pathname === '/api/bff/admin/users') listRequests.push(url)
    })
    const search = page.getByTestId('admin-users-search')
    await search.fill(`  ${searchValue}  `)
    const firstSearchResponse = waitForUsersResponse(page, { search: searchValue, offset: 0 })
    await search.press('Enter')
    assert.equal((await firstSearchResponse).status(), 200)
    await page.getByTestId('admin-users-table').waitFor()
    const firstSearchPage = expectedSearch.body.items.slice(0, 20)
    const searchedRows = await readEmailCells(page)
    assert.deepEqual(searchedRows, firstSearchPage.map(item => item.email), 'searched rows should match the real server-filtered response order')
    await assertRenderedAccounts(page, firstSearchPage, 'the searched C02 page')
    assert.ok(listRequests.some(url => url.searchParams.get('search') === searchValue
      && url.searchParams.get('limit') === '20' && url.searchParams.get('offset') === '0'),
    'submitted email search should call the server with a trimmed query and the page size')
    assert.match(await page.getByTestId('admin-users-pagination').innerText(), new RegExp(`(?:^|\\D)${expectedSearch.body.total}(?:\\D|$)`))

    {
      const next = page.getByTestId('admin-users-next')
      const secondPageResponse = waitForUsersResponse(page, { search: searchValue, offset: 20 })
      await next.click()
      assert.equal((await secondPageResponse).status(), 200)
      assert.ok(listRequests.some(url => url.searchParams.get('search') === searchValue
        && url.searchParams.get('limit') === '20' && url.searchParams.get('offset') === '20'),
      'pagination should request the server offset instead of filtering the loaded page in the browser')
      const nextRows = await readEmailCells(page)
      assert.deepEqual(nextRows, expectedSearch.body.items.slice(20, 40).map(item => item.email), 'the second page should match Rust offset order')
      await assertRenderedAccounts(page, expectedSearch.body.items.slice(20, 40), 'the second searched C02 page')
      assert.match(await page.getByTestId('admin-users-pagination').innerText(), new RegExp(`(?:^|\\D)${expectedSearch.body.total}(?:\\D|$)`))
      const firstPageResponse = waitForUsersResponse(page, { search: searchValue, offset: 0 })
      await page.getByTestId('admin-users-previous').click()
      assert.equal((await firstPageResponse).status(), 200)
      assert.deepEqual(await readEmailCells(page), expectedSearch.body.items.slice(0, 20).map(item => item.email))
    }
  })

  await t.test('support scope, no-results, refresh recovery, and responsive local table scrolling', async (t) => {
    const support = await makeContext('support')
    t.after(() => support.close())
    const supportResult = await expectJson(support, '/api/bff/admin/users?limit=100&offset=0')
    assert.equal(supportResult.body.limit, 100)
    assert.ok(supportResult.body.items.every(item => item.assigned_role === 'user'), 'Support scope should contain only ordinary User accounts')
    const { page, diagnostics } = await openUsers(support)
    t.after(() => page.close())
    const unmatched = page.getByTestId('admin-users-search')
    await unmatched.fill('a02-no-match-9e02d1@example.invalid')
    await unmatched.press('Enter')
    await page.getByTestId('admin-users-no-results').waitFor({ timeout: 20_000 })
    assert.equal(await page.getByTestId('admin-users-empty').count(), 0, 'a filtered zero-result search should use no-results')

    let heldRequest
    let releaseRequest
    const intercepted = new Promise(resolveIntercepted => { heldRequest = resolveIntercepted })
    const gate = new Promise(resolveGate => { releaseRequest = resolveGate })
    await page.route('**/api/bff/admin/users*', async (route) => {
      await heldRequest(route)
      await gate
      await route.continue()
    })
    const refreshPromise = page.getByTestId('admin-users-refresh').click()
    const route = await intercepted
    await page.getByTestId('admin-users-loading').waitFor({ timeout: 10_000 })
    releaseRequest()
    await refreshPromise
    await page.unroute('**/api/bff/admin/users*')
    await page.getByTestId('admin-users-no-results').waitFor({ timeout: 20_000 })
    assert.equal(await page.getByTestId('admin-users-error').count(), 0, 'a real Rust refresh should recover without an error state')
    void route

    await unmatched.fill('')
    await unmatched.press('Enter')
    await page.getByTestId('admin-users-table').waitFor({ timeout: 20_000 })

    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 960 })
      await page.waitForTimeout(100)
      const dimensions = await page.evaluate(() => ({
        viewport: document.documentElement.clientWidth,
        document: document.documentElement.scrollWidth,
        shell: document.querySelector('.app-dashboard')?.getBoundingClientRect().width ?? 0,
        table: document.querySelector('[data-testid="admin-users-table"]')?.getBoundingClientRect().width ?? 0,
        tableRegion: (() => {
          const table = document.querySelector('[data-testid="admin-users-table"]')
          const region = table?.parentElement
          return region ? {
            clientWidth: region.clientWidth,
            scrollWidth: region.scrollWidth,
            overflowX: getComputedStyle(region).overflowX,
            tabIndex: region.getAttribute('tabindex'),
          } : null
        })(),
      }))
      assert.ok(dimensions.document <= dimensions.viewport + 1, `the page should not overflow horizontally at ${width}px`)
      assert.ok(dimensions.shell <= width + 1, `the authenticated shell should fit at ${width}px`)
      assert.ok(dimensions.tableRegion, 'the user table should have a bounded scrolling region')
      assert.equal(dimensions.tableRegion.tabIndex, '0', 'the table scroll region should be keyboard focusable')
      if (dimensions.tableRegion.scrollWidth > dimensions.tableRegion.clientWidth + 1) {
        assert.ok(['auto', 'scroll'].includes(dimensions.tableRegion.overflowX),
          'wide table columns should scroll inside the table region instead of the page')
        const region = page.getByTestId('admin-users-table').locator('..')
        await region.focus()
        const before = await region.evaluate(element => element.scrollLeft)
        await region.press('ArrowRight')
        await page.waitForFunction((initialScroll) => {
          const table = document.querySelector('[data-testid="admin-users-table"]')
          return table?.parentElement && table.parentElement.scrollLeft > initialScroll
        }, before, { timeout: 3_000 })
        await region.evaluate(element => { element.scrollLeft = 0 })
      }
    }
    await page.setViewportSize({ width: 390, height: 960 })
    await captureScreenshot(page, 'a02-users-support-mobile-390.png')
    assertNoHydrationErrors(diagnostics, 'the Support users page')
  })

  await t.test('English and Spanish labels and administrative palette remain scoped', async (t) => {
    const context = await makeContext('admin')
    t.after(async () => {
      const reset = await context.request.patch(new URL('/api/bff/preferences', origin).href, {
        data: { locale: 'en', theme: 'light' },
        headers: { origin },
      })
      assert.equal(reset.status(), 200, 'the synthetic Admin fixture should be restored to English and light theme')
      await context.close()
    })
    const { page, diagnostics } = await openUsers(context)
    t.after(() => page.close())
    const english = await page.request.patch(new URL('/api/bff/preferences', origin).href, {
      data: { locale: 'en', theme: 'light' },
      headers: { origin },
    })
    assert.equal(english.status(), 200)
    await context.addCookies([{ name: 'nuxt-color-mode', value: 'dark', url: origin }])
    await page.reload({ waitUntil: 'domcontentloaded' })
    await page.getByTestId('admin-users-page').getByRole('heading', { name: 'Users', level: 1, exact: true }).waitFor()
    assert.equal(await page.locator('body').getAttribute('data-admin-theme'), 'light')
    const search = page.getByTestId('admin-users-search')
    const light = await page.evaluate(() => ({
      background: getComputedStyle(document.querySelector('.app-dashboard')).backgroundColor,
      sidebar: getComputedStyle(document.querySelector('.nav-sidebar')).backgroundColor,
      viewport: document.documentElement.clientWidth,
      width: document.documentElement.scrollWidth,
    }))
    assert.equal(light.background, 'rgb(232, 232, 232)')
    assert.equal(light.sidebar, 'rgb(228, 228, 228)')
    await search.focus()
    await page.waitForFunction(expected => {
      const input = document.querySelector('[data-testid="admin-users-search"]')
      return input && getComputedStyle(input).outlineColor === expected
    }, 'rgb(59, 59, 59)')
    await search.evaluate(element => element.blur())
    await captureScreenshot(page, 'a02-users-light-desktop-1440.png')

    const spanish = await page.request.patch(new URL('/api/bff/preferences', origin).href, {
      data: { locale: 'es', theme: 'dark' },
      headers: { origin },
    })
    assert.equal(spanish.status(), 200)
    await page.reload({ waitUntil: 'domcontentloaded' })
    await page.getByTestId('admin-users-page').getByRole('heading', { name: 'Usuarios', level: 1, exact: true }).waitFor()
    assert.equal(await page.locator('body').getAttribute('data-admin-theme'), 'dark')
    await page.getByRole('link', { name: 'Usuarios', exact: true }).waitFor()
    const spanishUsers = await expectJson(context, '/api/bff/admin/users?limit=20&offset=0')
    await assertRenderedAccounts(page, spanishUsers.body.items, 'the Spanish localized C02 page', spanishTranslations)
    const spanishHeaders = (await page.getByTestId('admin-users-table').locator('thead').innerText()).toLowerCase()
    assert.ok(spanishHeaders.includes('correo'), 'the email column should be localized to Spanish')
    assert.ok(spanishTranslations.admin.users.roles.user, 'Spanish role labels should exist')
    const dark = await page.evaluate(() => ({
      theme: document.body.getAttribute('data-admin-theme'),
      backgroundToken: getComputedStyle(document.body).getPropertyValue('--color-background').trim(),
      navigationToken: getComputedStyle(document.body).getPropertyValue('--color-navigation-surface').trim(),
      background: getComputedStyle(document.querySelector('.app-dashboard')).backgroundColor,
      viewport: document.documentElement.clientWidth,
      width: document.documentElement.scrollWidth,
    }))
    assert.equal(dark.theme, 'dark')
    assert.match(dark.backgroundToken, /^#(?:000|000000)$/i)
    assert.match(dark.navigationToken, /^#(?:000|000000)$/i)
    assert.equal(dark.background, 'rgb(0, 0, 0)')
    assert.ok(dark.width <= dark.viewport + 1, 'the translated dark page should not overflow')
    await search.focus()
    await page.waitForFunction(expected => {
      const input = document.querySelector('[data-testid="admin-users-search"]')
      return input && getComputedStyle(input).outlineColor === expected
    }, 'rgb(255, 255, 255)')
    await search.evaluate(element => element.blur())
    await captureScreenshot(page, 'a02-users-dark-es-desktop-1440.png')
    assertNoHydrationErrors(diagnostics, 'the localized themed users page')
  })

  await t.test('a transport failure is visible and a subsequent real request recovers', async (t) => {
    const context = await makeContext('admin')
    t.after(() => context.close())
    const { page } = await openUsers(context)
    t.after(() => page.close())
    let aborted = false
    await page.route('**/api/bff/admin/users*', async (route) => {
      if (!aborted) {
        aborted = true
        await route.abort('failed')
        return
      }
      await route.continue()
    })
    await page.getByTestId('admin-users-refresh').click()
    await page.getByTestId('admin-users-error').waitFor({ timeout: 15_000 })
    await page.unroute('**/api/bff/admin/users*')
    await page.getByTestId('admin-users-refresh').click()
    await page.getByTestId('admin-users-error').waitFor({ state: 'detached', timeout: 20_000 })
    await page.getByTestId('admin-users-table').waitFor()
    assert.ok((await readRows(page)).length > 0, 'the real backend request should restore rows after transport recovery')
  })
})
