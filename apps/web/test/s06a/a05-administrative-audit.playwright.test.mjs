import assert from 'node:assert/strict'
import { mkdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.S06A_A05_ORIGIN ?? 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = process.env.S06A_A05_SECRET_FILE ?? resolve(privateRoot, 's05a-test-key')
const screenshotRoot = process.env.S06A_A05_SCREENSHOT_DIR
  ? resolve(process.env.S06A_A05_SCREENSHOT_DIR)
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

async function readAudit(context, query = {}, status = 200) {
  const params = new URLSearchParams(Object.entries({ limit: 20, offset: 0, ...query })
    .map(([key, value]) => [key, String(value)]))
  const path = `/api/bff/admin/audit?${params}`
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  assert.equal(response.status(), status, `${path} should return ${status}`)
  return { response, body: JSON.parse(text), text }
}

function observe(page) {
  const diagnostics = { hydration: [], pageErrors: [], auditRequests: [], userDetailRequests: [] }
  page.on('pageerror', error => diagnostics.pageErrors.push(error.message.slice(0, 300)))
  page.on('console', message => {
    if (message.type() === 'error' && /hydration|hydrated|server rendered/i.test(message.text())) {
      diagnostics.hydration.push(message.text().slice(0, 300))
    }
  })
  page.on('request', request => {
    const pathname = new URL(request.url()).pathname
    if (pathname === '/api/bff/admin/audit') diagnostics.auditRequests.push(new URL(request.url()))
    if (/^\/api\/bff\/admin\/users\/[^/]+$/.test(pathname)) diagnostics.userDetailRequests.push(pathname)
  })
  return diagnostics
}

async function openAudit(context, query = '') {
  const page = await context.newPage()
  const diagnostics = observe(page)
  const response = await page.goto(`${origin}/admin/audit${query}`, { waitUntil: 'domcontentloaded', timeout: 30_000 })
  return { page, diagnostics, response }
}

async function setPreferences(context, preferences) {
  const response = await context.request.patch(new URL('/api/bff/preferences', origin).href, {
    data: preferences,
    headers: { origin },
  })
  assert.equal(response.status(), 200, 'the preferences BFF should persist synthetic actor display settings')
}

function assertClean(diagnostics, description) {
  assert.deepEqual(diagnostics.hydration, [], `${description} should not report hydration warnings`)
  assert.deepEqual(diagnostics.pageErrors, [], `${description} should not throw in the browser`)
}

async function capture(page, fileName) {
  if (!screenshotRoot) return
  const identities = page.locator('[data-testid="admin-audit-row"] td:nth-child(2), [data-testid="admin-audit-row"] td:nth-child(4), [data-testid="admin-audit-row"] dl > div:nth-child(-n+2) dd')
  for (const identity of await identities.all()) {
    const value = await identity.innerText()
    if (value.includes('@')) assert.match(value, /\.test$/i, 'screenshots may contain only synthetic account emails')
  }
  const panel = page.getByTestId('admin-audit-panel')
  if (await panel.isVisible()) {
    for (const email of (await panel.innerText()).match(/[^\s@]+@[^\s@]+/g) ?? []) {
      assert.match(email, /\.test$/i, 'the audit panel screenshot may contain only synthetic account emails')
    }
  }
  mkdirSync(screenshotRoot, { recursive: true })
  await page.screenshot({
    path: resolve(screenshotRoot, fileName),
    fullPage: false,
    animations: 'disabled',
  })
}

function expectedPanelValues(event, locale) {
  const audit = locale.admin.audit
  const actor = event.actor_kind === 'private_provisioner'
    ? audit.privateProvisioner
    : event.actor_current_identity?.email ?? event.actor_user_id ?? audit.notRecorded
  const target = event.target_current_identity?.display_name
    ?? event.target_current_identity?.email ?? event.target_user_id
  return [
    formatDate(event.happened_at),
    audit.actorKinds[event.actor_kind],
    actor,
    event.actor_current_identity?.email ?? audit.identityUnavailable,
    event.actor_current_identity?.display_name ?? audit.notRecorded,
    event.actor_effective_role_at_event ? audit.roles[event.actor_effective_role_at_event] : audit.notRecorded,
    target,
    event.target_current_identity?.email ?? audit.identityUnavailable,
    event.target_current_identity?.display_name ?? audit.notRecorded,
    audit.actions[event.action],
    audit.outcomes[event.outcome],
    audit.reasons[event.reason],
    event.before_role ? audit.roles[event.before_role] : audit.notRecorded,
    event.after_role ? audit.roles[event.after_role] : audit.notRecorded,
    event.before_status ? locale.admin.users.statuses[event.before_status] : audit.notRecorded,
    event.after_status ? locale.admin.users.statuses[event.after_status] : audit.notRecorded,
    event.event_id,
    event.target_user_id,
    ...(event.actor_user_id ? [event.actor_user_id] : []),
  ]
}

function formatDate(value) {
  return new Intl.DateTimeFormat('es-ES', {
    dateStyle: 'medium',
    timeStyle: 'short',
    hour12: false,
    timeZone: 'UTC',
  }).format(new Date(value))
}

function mobileEventTrigger(page, eventId) {
  return page.getByTestId('admin-audit-cards')
    .locator(`[data-event-id="${eventId}"]`)
    .getByTestId('admin-audit-event')
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48, 'the isolated browser harness should use an ephemeral Auth.js secret')
  for (const label of ['owner', 'admin', 'support', 'user']) fixture(label)
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('S06a-A05 administrative audit history', { timeout: 180_000 }, async (t) => {
  await t.test('global Owner/Admin gate, SSR C05 rows, filters and pagination', async (t) => {
    const owner = await makeContext('owner')
    const admin = await makeContext('admin')
    const support = await makeContext('support')
    const user = await makeContext('user')
    t.after(async () => Promise.all([owner.close(), admin.close(), support.close(), user.close()]))
    await setPreferences(owner, { locale: 'en', theme: 'light' })
    const first = await readAudit(owner)
    assert.equal(first.body.limit, 20)
    assert.equal(first.body.offset, 0)
    assert.equal(first.body.items.length, 20)
    assert.equal(first.body.has_more, true)
    assert.deepEqual(Object.keys(first.body).sort(), ['has_more', 'items', 'limit', 'offset'])
    const adminFirst = await readAudit(admin)
    const history = event => ({ ...event, actor_current_identity: null, target_current_identity: null })
    assert.deepEqual(adminFirst.body.items.map(history), first.body.items.map(history),
      'Owner and Admin should receive the same historical events, with current identities separately scoped')
    const restricted = adminFirst.body.items.find(event => event.event_id === fixtures.auditRestrictedTargetEventId)
    assert.ok(restricted, 'Admin should see the event for the out-of-scope account')
    assert.equal(restricted.target_current_identity, null, 'C05 must redact out-of-scope current identities')
    await readAudit(support, {}, 403)
    await readAudit(user, {}, 403)
    await readAudit(owner, { target_user_id: 'not-a-uuid' }, 400)
    await readAudit(owner, { target_user_id: '00000000-0000-0000-0000-000000000000' }, 400)
    await readAudit(owner, { offset: 100001 }, 400)
    await readAudit(owner, { limit: 51 }, 400)
    await readAudit(owner, { actor_user_id: fixture('owner').id }, 400)

    for (const context of [owner, admin]) {
      const dashboard = await context.newPage()
      t.after(() => dashboard.close())
      await dashboard.goto(`${origin}/dashboard`, { waitUntil: 'domcontentloaded' })
      const auditLink = dashboard.getByRole('link', { name: 'Audit log', exact: true })
      await auditLink.waitFor()
      await auditLink.click()
      await dashboard.waitForURL('**/admin/audit')
      await dashboard.getByTestId('admin-audit-page').waitFor()
    }
    const supportDashboard = await support.newPage()
    t.after(() => supportDashboard.close())
    await supportDashboard.goto(`${origin}/dashboard`, { waitUntil: 'domcontentloaded' })
    await supportDashboard.locator('.nav-sidebar').waitFor()
    await supportDashboard.getByRole('link', { name: 'Users', exact: true }).waitFor()
    assert.equal(await supportDashboard.getByRole('link', { name: 'Audit log', exact: true }).count(), 0,
      'Support should not see the global audit navigation entry')
    assert.equal(await supportDashboard.getByRole('link', { name: 'Users', exact: true }).count(), 1,
      'Support retains the separately authorized Users entry')
    const userDashboard = await user.newPage()
    t.after(() => userDashboard.close())
    await userDashboard.goto(`${origin}/dashboard`, { waitUntil: 'domcontentloaded' })
    await userDashboard.locator('.app-dashboard').waitFor()
    await userDashboard.locator('.nav-sidebar .nav-footer-button').waitFor()
    assert.equal(await userDashboard.getByRole('link', { name: 'Audit log', exact: true }).count(), 0,
      'an ordinary User should not see the global audit navigation entry')

    const supportDirect = await openAudit(support)
    t.after(() => supportDirect.page.close())
    assert.equal(supportDirect.response?.status(), 403)
    assert.equal(await supportDirect.page.getByTestId('admin-audit-page').count(), 0)
    const userDirect = await openAudit(user)
    t.after(() => userDirect.page.close())
    assert.equal(userDirect.response?.status(), 403)
    assert.equal(await userDirect.page.getByTestId('admin-audit-page').count(), 0)

    const { page, response, diagnostics } = await openAudit(owner)
    t.after(() => page.close())
    assert.equal(response?.status(), 200)
    assert.match(response.headers()['cache-control'] ?? '', /private/i)
    assert.match(response.headers()['cache-control'] ?? '', /no-store/i)
    const html = await response.text()
    for (const sensitive of [secret, fixture('owner').access, fixture('owner').refresh]) {
      assert.ok(!html.includes(sensitive), 'C05 SSR must not include credentials')
    }
    for (const forbidden of ['session_id', 'user_agent', 'ip_address', 'operation_proof', 'access_token', 'refresh_token']) {
      assert.ok(!first.text.includes(forbidden), `the minimized C05 API must not include ${forbidden}`)
      assert.ok(!html.includes(forbidden), `the C05 document must not include ${forbidden}`)
    }
    await page.getByTestId('admin-audit-page').waitFor()
    await page.getByTestId('admin-audit-table').waitFor()
    await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))
    assert.deepEqual(diagnostics.auditRequests, [], 'hydrating C05 SSR should not issue a duplicate browser read')
    const rows = page.getByTestId('admin-audit-table').locator('tbody tr')
    assert.equal(await rows.count(), 20)
    assert.deepEqual(await rows.evaluateAll(elements => elements.map(element => element.dataset.eventId)),
      fixtures.auditEventIds.slice(0, 20))
    assert.equal(await page.locator('.app-dashboard').evaluate(element =>
      getComputedStyle(element).backgroundColor), 'rgb(232, 232, 232)')
    await capture(page, 'a05-audit-en-light-desktop-1440.png')
    for (const [index, row] of (await rows.all()).entries()) {
      const event = first.body.items[index]
      assert.equal(await row.locator('time').getAttribute('datetime'), event.happened_at,
        `C05 row ${index + 1} should preserve fixed event ordering`)
      const cells = row.locator('td')
      const actor = event.actor_kind === 'private_provisioner'
        ? english.admin.audit.privateProvisioner
        : event.actor_current_identity?.email ?? event.actor_user_id ?? english.admin.audit.notRecorded
      const target = event.target_current_identity?.display_name
        ?? event.target_current_identity?.email ?? event.target_user_id
      assert.equal(await cells.nth(1).innerText(), actor)
      assert.equal(await cells.nth(2).innerText(), english.admin.audit.actions[event.action])
      assert.equal(await cells.nth(3).innerText(), target)
      assert.equal(await cells.nth(4).innerText(), english.admin.audit.outcomes[event.outcome])
      assert.equal(await cells.nth(5).innerText(), english.admin.audit.reasons[event.reason])
    }

    const secondResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === '/api/bff/admin/audit'
        && url.searchParams.get('offset') === '20'
        && url.searchParams.get('limit') === '20'
    })
    await page.getByTestId('admin-audit-next').click()
    assert.equal((await secondResponse).status(), 200)
    const second = await readAudit(owner, { offset: 20 })
    assert.equal(second.body.offset, 20)
    assert.equal(second.body.has_more, false)
    assert.equal(await rows.count(), second.body.items.length)
    assert.deepEqual(await rows.evaluateAll(elements => elements.map(element => element.dataset.eventId)),
      fixtures.auditEventIds.slice(20))
    assert.ok(second.body.items.length > 0)
    assert.equal(await rows.first().locator('time').getAttribute('datetime'), second.body.items[0].happened_at)
    assert.equal(await page.getByTestId('admin-audit-next').isDisabled(), true)

    const previousResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === '/api/bff/admin/audit' && url.searchParams.get('offset') === '0'
    })
    await page.getByTestId('admin-audit-previous').click()
    assert.equal((await previousResponse).status(), 200)
    await rows.first().waitFor()
    assert.equal(await rows.count(), 20)
    const targetId = fixtures.auditVisibleTargetId
    assert.equal(typeof targetId, 'string', 'the synthetic target filter fixture should exist')
    const filtered = await readAudit(owner, { target_user_id: targetId })
    assert.ok(filtered.body.items.length > 0, 'C05 should include events for the synthetic target')
    assert.ok(filtered.body.items.every(event => event.target_user_id === targetId))
    const filter = page.getByTestId('admin-audit-filter')
    await filter.fill(targetId)
    const filterResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === '/api/bff/admin/audit' && url.searchParams.get('target_user_id') === targetId
    })
    await page.getByTestId('admin-audit-apply').click()
    assert.equal((await filterResponse).status(), 200)
    await rows.first().waitFor()
    const filteredRows = await rows.all()
    assert.equal(filteredRows.length, filtered.body.items.length)
    for (const [index, row] of filteredRows.entries()) {
      const event = filtered.body.items[index]
      assert.equal(await row.locator('time').getAttribute('datetime'), event.happened_at)
      const target = event.target_current_identity?.display_name
        ?? event.target_current_identity?.email ?? event.target_user_id
      assert.equal(await row.locator('td').nth(3).innerText(), target)
    }
    const clearResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === '/api/bff/admin/audit' && url.searchParams.get('target_user_id') === null
    })
    await page.getByTestId('admin-audit-clear').click()
    assert.equal((await clearResponse).status(), 200)
    await rows.first().waitFor()
    assert.equal(await filter.inputValue(), '')
    assert.equal(await rows.count(), 20)

    const emptyTargetId = fixtures.auditEmptyTargetId
    const emptyFilter = await readAudit(owner, { target_user_id: emptyTargetId })
    assert.equal(emptyFilter.body.items.length, 0)
    let releaseStale
    let markStale
    const staleIntercepted = new Promise(resolveIntercepted => { markStale = resolveIntercepted })
    const staleGate = new Promise(resolveGate => { releaseStale = resolveGate })
    let staleFinished
    const staleFinishedPromise = new Promise(resolveFinished => { staleFinished = resolveFinished })
    await page.route('**/api/bff/admin/audit?*', async route => {
      const target = new URL(route.request().url()).searchParams.get('target_user_id')
      if (target !== targetId) return route.continue()
      const responseBody = await route.fetch()
      markStale()
      await staleGate
      try {
        await route.fulfill({ response: responseBody })
      } finally {
        staleFinished()
      }
    })
    await filter.fill(targetId)
    await page.getByTestId('admin-audit-apply').click()
    await Promise.race([staleIntercepted, page.waitForTimeout(15_000).then(() => {
      throw new Error('the held target-filter C05 response did not arrive')
    })])
    await filter.fill(emptyTargetId)
    await page.getByTestId('admin-audit-apply').click()
    await page.getByTestId('admin-audit-empty').waitFor({ timeout: 20_000 })
    assert.equal(await rows.count(), 0)
    releaseStale()
    await staleFinishedPromise
    await page.waitForTimeout(100)
    assert.equal(await page.getByTestId('admin-audit-empty').count(), 1,
      'a late response for the previous C05 target filter must not replace the current empty result')
    await page.unroute('**/api/bff/admin/audit?*')
    const finalClearResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === '/api/bff/admin/audit' && url.searchParams.get('target_user_id') === null
    })
    await page.getByTestId('admin-audit-clear').click()
    assert.equal((await finalClearResponse).status(), 200)
    await page.getByTestId('admin-audit-table').waitFor()

    let releaseError
    let markError
    const errorIntercepted = new Promise(resolveIntercepted => { markError = resolveIntercepted })
    const errorGate = new Promise(resolveGate => { releaseError = resolveGate })
    let firstError = true
    await page.route('**/api/bff/admin/audit*', async route => {
      if (!firstError) return route.continue()
      firstError = false
      markError()
      await errorGate
      await route.abort('failed')
    })
    const refreshClick = page.getByTestId('admin-audit-refresh').click()
    await Promise.race([errorIntercepted, page.waitForTimeout(15_000).then(() => {
      throw new Error('the C05 refresh request did not reach the controlled error gate')
    })])
    await page.getByTestId('admin-audit-loading').waitFor()
    releaseError()
    await refreshClick
    await page.getByTestId('admin-audit-error').waitFor({ timeout: 20_000 })
    await page.getByTestId('admin-audit-retry').click()
    await page.getByTestId('admin-audit-table').waitFor({ timeout: 20_000 })
    await page.unroute('**/api/bff/admin/audit*')
    assertClean(diagnostics, 'C05 SSR, filtering, and pagination')
  })

  await t.test('global audit does not grant C03 access; detail panel null snapshots, localization and stale query protection', async (t) => {
    const context = await makeContext('admin', { width: 390, height: 960 })
    t.after(async () => {
      await setPreferences(context, { locale: 'en', theme: 'light' })
      await context.close()
    })
    await setPreferences(context, { locale: 'es', theme: 'dark' })
    const first = await readAudit(context)
    const outOfScopeTargetId = fixtures.auditOutOfScopeTargetId
    const globalEvent = first.body.items.find(event => event.target_user_id === outOfScopeTargetId)
    assert.ok(globalEvent, 'the global C05 page should include the synthetic out-of-scope target event')
    const protectedDetail = await context.request.get(new URL(`/api/bff/admin/users/${outOfScopeTargetId}`, origin).href)
    assert.equal(protectedDetail.status(), 404,
      'global audit visibility must not grant account detail access to the event target')

    const { page, diagnostics } = await openAudit(context)
    t.after(() => page.close())
    await page.getByTestId('admin-audit-page').waitFor()
    await page.getByTestId('admin-audit-cards').waitFor()
    await page.getByTestId('admin-audit-table').waitFor({ state: 'hidden' })
    const second = await readAudit(context, { offset: 20 })
    const secondPageResponse = page.waitForResponse(result => {
      const url = new URL(result.url())
      return url.pathname === '/api/bff/admin/audit' && url.searchParams.get('offset') === '20'
    })
    await page.getByTestId('admin-audit-next').click()
    assert.equal((await secondPageResponse).status(), 200)
    const deletedActorEvent = second.body.items.find(event => event.event_id === fixtures.auditDeletedActorEventId)
    assert.ok(deletedActorEvent, 'the deleted-actor snapshot event should appear on the second real C05 page')
    const eventButton = mobileEventTrigger(page, deletedActorEvent.event_id)
    await eventButton.press('Enter')
    const panel = page.getByTestId('admin-audit-panel')
    await panel.waitFor()
    const panelText = await panel.innerText()
    assert.ok(panelText.includes(deletedActorEvent.event_id))
    assert.ok(panelText.includes(deletedActorEvent.target_user_id))
    if (deletedActorEvent.actor_current_identity === null) {
      assert.ok(panelText.includes(spanish.admin.audit.identityUnavailable), 'deleted actors should use the localized identity fallback')
      assert.ok(panelText.includes(deletedActorEvent.actor_user_id), 'deleted actor history should retain its UUID fallback')
    }
    if (deletedActorEvent.target_current_identity === null) {
      assert.ok(panelText.includes(spanish.admin.audit.identityUnavailable))
      assert.ok(panelText.includes(deletedActorEvent.target_user_id))
    }
    const panelValues = await panel.locator('dd').allTextContents()
    assert.deepEqual(panelValues, expectedPanelValues(deletedActorEvent, spanish),
      'the detail drawer should faithfully present C05 identities, UUID fallback and historical null snapshots')
    await page.waitForFunction(() => document.querySelector('[role="dialog"]')?.contains(document.activeElement))
    await page.keyboard.press('Tab')
    await page.waitForFunction(() => document.querySelector('[role="dialog"]')?.contains(document.activeElement))
    await page.keyboard.press('Escape')
    await panel.waitFor({ state: 'detached' })
    await page.waitForFunction(id => document.activeElement?.getAttribute('data-event-id') === id, deletedActorEvent.event_id)

    const provisionerEvent = second.body.items.find(event => event.event_id === fixtures.auditProvisionerEventId)
    assert.ok(provisionerEvent, 'the second C05 page should include the private provisioner event')
    const provisionerButton = mobileEventTrigger(page, provisionerEvent.event_id)
    await provisionerButton.click()
    await panel.waitFor()
    const provisionerText = await panel.innerText()
    assert.ok(provisionerText.includes(spanish.admin.audit.privateProvisioner))
    assert.deepEqual(await panel.locator('dd').allTextContents(), expectedPanelValues(provisionerEvent, spanish))
    if (provisionerEvent.actor_user_id === null) {
      assert.equal(await panel.getByText(spanish.admin.audit.columns.actorId, { exact: true }).count(), 0)
    }
    await page.keyboard.press('Escape')
    await panel.waitFor({ state: 'detached' })

    const roleEvent = second.body.items.find(event => event.event_id === fixtures.auditRoleSnapshotEventId)
    assert.ok(roleEvent)
    assert.equal(roleEvent.actor_effective_role_at_event, 'admin')
    await mobileEventTrigger(page, roleEvent.event_id).click()
    await panel.waitFor()
    assert.equal(await panel.getByTestId('admin-audit-field-actor-role').locator('dd').innerText(), spanish.admin.audit.roles.admin)
    assert.equal(await page.getByRole('dialog').evaluate(element =>
      getComputedStyle(element).backgroundColor), 'rgb(0, 0, 0)')
    assert.deepEqual(diagnostics.userDetailRequests, [], 'opening audit events must not request protected account details')
    await capture(page, 'a05-audit-es-dark-panel-390.png')
    await page.keyboard.press('Escape')
    await panel.waitFor({ state: 'detached' })

    await page.getByTestId('admin-audit-page').scrollIntoViewIfNeeded()
    await capture(page, 'a05-audit-es-dark-mobile-390.png')
    await page.setViewportSize({ width: 1440, height: 960 })
    await page.getByTestId('admin-audit-table').waitFor()
    assert.equal(await page.getByTestId('admin-audit-cards').isVisible(), false)
    const bounds = await page.evaluate(() => ({ viewport: document.documentElement.clientWidth, document: document.documentElement.scrollWidth }))
    assert.ok(bounds.document <= bounds.viewport + 1, 'the desktop audit table should not overflow the viewport')
    await page.getByTestId('admin-audit-page').scrollIntoViewIfNeeded()
    await capture(page, 'a05-audit-es-dark-desktop-1440.png')
    assertClean(diagnostics, 'C05 panel and responsive theme flow')
  })
})
