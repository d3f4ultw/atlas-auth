import assert from 'node:assert/strict'
import { mkdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.S06A_A06_ORIGIN ?? 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = process.env.S06A_A06_SECRET_FILE ?? resolve(privateRoot, 's05a-test-key')
const screenshotRoot = process.env.S06A_A06_SCREENSHOT_DIR
  ? resolve(process.env.S06A_A06_SCREENSHOT_DIR)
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
  const context = await browser.newContext({ viewport, reducedMotion: 'no-preference' })
  await context.addCookies([{
    name: cookieName,
    value: token,
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

async function setPreferences(context, preferences) {
  const response = await context.request.patch(new URL('/api/bff/preferences', origin).href, {
    data: preferences,
    headers: { origin },
  })
  assert.equal(response.status(), 200, 'the preferences BFF should persist synthetic actor appearance settings')
}

async function readAudit(context) {
  const response = await context.request.get(new URL('/api/bff/admin/audit?limit=20&offset=0', origin).href)
  const text = await response.text()
  assert.equal(response.status(), 200)
  return { response, body: JSON.parse(text), text }
}

async function readUsers(context, search) {
  const params = new URLSearchParams({ search, limit: '20', offset: '0' })
  const response = await context.request.get(new URL(`/api/bff/admin/users?${params}`, origin).href)
  const text = await response.text()
  assert.equal(response.status(), 200)
  return { response, body: JSON.parse(text), text }
}

function diagnostics(page) {
  const result = { consoleErrors: [], pageErrors: [], failedRequests: [], httpErrors: [], auditRequests: [] }
  page.on('console', message => {
    if (message.type() === 'error' || (message.type() === 'warning' && /hydrat/i.test(message.text()))) {
      result.consoleErrors.push(message.text().slice(0, 300))
    }
  })
  page.on('pageerror', error => result.pageErrors.push(error.message.slice(0, 300)))
  page.on('requestfailed', request => {
    result.failedRequests.push({ path: new URL(request.url()).pathname, error: request.failure()?.errorText })
  })
  page.on('request', request => {
    const url = new URL(request.url())
    if (url.pathname === '/api/bff/admin/audit') result.auditRequests.push(url.pathname)
  })
  page.on('response', response => {
    if (response.status() >= 400) result.httpErrors.push({
      path: new URL(response.url()).pathname,
      status: response.status(),
    })
  })
  return result
}

async function assertNoDocumentOverflow(page, width, label) {
  const dimensions = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
    body: document.body.scrollWidth,
  }))
  assert.ok(dimensions.document <= dimensions.viewport + 1,
    `${label} should fit the ${width}px layout viewport without document overflow`)
  assert.ok(dimensions.body <= dimensions.viewport + 1,
    `${label} body should fit the ${width}px layout viewport without body overflow`)
}

async function assertFieldFits(field, containerSelector) {
  const fits = await field.evaluate((element, selector) => {
    const fieldBox = element.getBoundingClientRect()
    const containerBox = element.closest(selector)?.getBoundingClientRect()
    return Boolean(containerBox && fieldBox.left >= containerBox.left
      && fieldBox.right <= Math.min(containerBox.right, document.documentElement.clientWidth) + 1
      && element.scrollWidth <= element.clientWidth + 1)
  }, containerSelector)
  assert.ok(fits, 'the full identity field should wrap within its visible container')
}

async function waitForEventPanelPosition(page) {
  await page.waitForFunction(() => {
    const dialog = document.querySelector('[role="dialog"]')
    return dialog && dialog.getBoundingClientRect().right <= document.documentElement.clientWidth + 1
  })
}

async function assertForcedColorIcon(button, surface) {
  const paint = await button.locator('.iconify').evaluate((element, selector) => {
    const style = getComputedStyle(element)
    return {
      mask: style.maskImage,
      foreground: style.color,
      fill: style.backgroundColor,
      backdrop: getComputedStyle(element.closest(selector)).backgroundColor,
    }
  }, surface)
  assert.notEqual(paint.mask, 'none')
  assert.equal(paint.fill, paint.foreground)
  assert.notEqual(paint.fill, paint.backdrop, 'the forced-color control glyph should remain visible')
}

async function capture(page, fileName) {
  if (!screenshotRoot) return
  const content = await page.locator('body').innerText()
  const emails = content.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+/gi) ?? []
  assert.ok(emails.length > 0, 'the screenshot should have synthetic account data')
  assert.ok(emails.every(email => /\.test$/i.test(email)), 'screenshots may contain only synthetic .test account emails')
  mkdirSync(screenshotRoot, { recursive: true })
  await page.screenshot({
    path: resolve(screenshotRoot, fileName),
    fullPage: false,
    animations: 'disabled',
  })
}

function durationMilliseconds(value) {
  return value.split(',').map(token => token.trim()).map(token => {
    const amount = Number.parseFloat(token)
    return token.endsWith('ms') ? amount : amount * 1000
  })
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48, 'the built-runtime browser harness should use an ephemeral Auth.js secret')
  for (const label of ['owner', 'admin', 'support', 'user']) fixture(label)
  assert.equal(typeof fixtures.longContentTargetId, 'string', 'the synthetic long-content target should exist')
  assert.equal(typeof fixtures.longContentAuditEventId, 'string', 'the synthetic long-content audit event should exist')
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('S06a-A06 responsive accessibility and visual acceptance', { timeout: 180_000 }, async (t) => {
  await t.test('SSR, long audit identity, EN/ES themes, forced colors and keyboard detail panel', async (t) => {
    const context = await makeContext('owner')
    t.after(async () => {
      await setPreferences(context, { locale: 'en', theme: 'light' })
      await context.close()
    })
    await setPreferences(context, { locale: 'en', theme: 'light' })
    const expected = await readAudit(context)
    const event = expected.body.items.find(row => row.event_id === fixtures.longContentAuditEventId)
    assert.ok(event, 'the synthetic long-content event should be present in the first C05 page')
    assert.equal(event.target_user_id, fixtures.longContentTargetId)
    const longName = event.target_current_identity?.display_name
    assert.equal(typeof longName, 'string')
    assert.ok(longName.length >= 80, 'the target identity should exercise long-content wrapping')
    assert.ok(longName.startsWith('Alexandria-Montgomery-A06-Visual-Content-')
      && longName.endsWith('SurnamePart'), 'the C05 screenshot identity should carry its synthetic marker')
    if (event.target_current_identity?.email) assert.match(event.target_current_identity.email, /\.test$/i)

    const page = await context.newPage()
    const evidence = diagnostics(page)
    const response = await page.goto(`${origin}/admin/audit`, { waitUntil: 'domcontentloaded', timeout: 30_000 })
    assert.equal(response?.status(), 200)
    assert.match(response.headers()['cache-control'] ?? '', /private/i)
    assert.match(response.headers()['cache-control'] ?? '', /no-store/i)
    const html = await response.text()
    assert.match(html, /<html\b[^>]*\slang="en"/)
    assert.match(html, /<body\b[^>]*\bdata-admin-theme="light"/)
    assert.ok(html.includes(event.event_id))
    assert.ok(html.includes(longName), 'the SSR document should contain authorized C05 identity data')
    for (const sensitive of [secret, fixture('owner').access, fixture('owner').refresh]) {
      assert.ok(!html.includes(sensitive), 'the SSR document must not include authentication secrets')
    }
    await page.getByTestId('admin-audit-page').waitFor()
    await page.getByTestId('admin-audit-table').waitFor()
    await page.waitForFunction(() => {
      const refresh = document.querySelector('[data-testid="admin-audit-refresh"]')
      return refresh instanceof HTMLButtonElement && !refresh.disabled
    })
    await page.evaluate(() => new Promise(resolveFrames => requestAnimationFrame(() => requestAnimationFrame(resolveFrames))))
    assert.deepEqual(evidence.auditRequests, [], 'SSR hydration should not repeat the same C05 read in the browser')
    assert.equal(await page.getByTestId('admin-audit-page').getByRole('heading', { level: 1 }).innerText(), english.admin.audit.title)
    assert.equal(await page.locator('html').getAttribute('lang'), 'en')
    assert.equal(await page.locator('body').getAttribute('data-admin-theme'), 'light')

    const row = page.getByTestId('admin-audit-table')
      .locator(`[data-testid="admin-audit-row"][data-event-id="${event.event_id}"]`)
    assert.ok((await row.locator('td').nth(3).textContent()).includes(longName),
      'the long synthetic identity should remain available in the event row')
    const successBadge = row.getByText(english.admin.audit.outcomes.success, { exact: true })
    const successContrast = await successBadge.evaluate((element) => {
      const canvas = document.createElement('canvas')
      canvas.width = canvas.height = 1
      const context = canvas.getContext('2d')
      const colors = []
      for (let surface = element; surface; surface = surface.parentElement) {
        colors.unshift(getComputedStyle(surface).backgroundColor)
      }
      function paint(color) {
        context.fillStyle = color
        context.fillRect(0, 0, 1, 1)
      }
      function luminance() {
        const [red, green, blue] = Array.from(context.getImageData(0, 0, 1, 1).data.slice(0, 3), (channel) => {
          const value = channel / 255
          return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4
        })
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue
      }
      paint('white')
      colors.forEach(paint)
      const background = luminance()
      paint(getComputedStyle(element).color)
      const foreground = luminance()
      return (Math.max(foreground, background) + 0.05) / (Math.min(foreground, background) + 0.05)
    })
    assert.ok(successContrast >= 4.5, `light success badge contrast should be at least 4.5:1, got ${successContrast}`)
    const trigger = row.getByTestId('admin-audit-event')
    await trigger.focus()
    await page.keyboard.press('Enter')
    const panel = page.getByTestId('admin-audit-panel')
    await panel.waitFor()
    assert.equal(await panel.getByTestId('admin-audit-field-target-display-name').locator('dd').innerText(), longName,
      'the event panel should preserve the long current display name')
    const longNameBox = await panel.getByTestId('admin-audit-field-target-display-name').locator('dd').evaluate(element => {
      const rect = element.getBoundingClientRect()
      const style = getComputedStyle(element)
      return { right: rect.right, width: rect.width, scrollWidth: element.scrollWidth, overflowWrap: style.overflowWrap }
    })
    assert.ok(longNameBox.width > 0)
    assert.ok(longNameBox.overflowWrap === 'break-word' || longNameBox.overflowWrap === 'anywhere')
    assert.ok(longNameBox.scrollWidth <= longNameBox.width + 2,
      'the long detail identity should wrap inside its drawer field')
    const dialog = page.getByRole('dialog')
    await waitForEventPanelPosition(page)
    await assertFieldFits(panel.getByTestId('admin-audit-field-target-display-name').locator('dd'), '[role="dialog"]')
    assert.equal(await dialog.evaluate(element => element.contains(document.activeElement)), true)
    await page.keyboard.press('Escape')
    await panel.waitFor({ state: 'detached' })
    assert.equal(await trigger.evaluate(element => document.activeElement === element), true,
      'Escape should restore focus to the event details control')
    await page.getByTestId('admin-audit-page').scrollIntoViewIfNeeded()
    await capture(page, 'a06-audit-long-en-light-1440.png')

    await setPreferences(context, { locale: 'es', theme: 'dark' })
    const darkResponse = await page.reload({ waitUntil: 'domcontentloaded' })
    const darkHtml = await darkResponse.text()
    assert.match(darkHtml, /<html\b[^>]*\slang="es"/)
    assert.match(darkHtml, /<body\b[^>]*\bdata-admin-theme="dark"/)
    await page.getByTestId('admin-audit-page').waitFor()
    assert.equal(await page.getByTestId('admin-audit-page').getByRole('heading', { level: 1 }).innerText(), spanish.admin.audit.title)
    assert.equal(await page.locator('html').getAttribute('lang'), 'es')
    assert.equal(await page.locator('body').getAttribute('data-admin-theme'), 'dark')
    await page.emulateMedia({ forcedColors: 'active' })
    const filter = page.getByTestId('admin-audit-filter')
    await filter.focus()
    const forcedFocus = await filter.evaluate(element => {
      const style = getComputedStyle(element)
      return { outlineStyle: style.outlineStyle, outlineWidth: style.outlineWidth, outlineColor: style.outlineColor }
    })
    assert.notEqual(forcedFocus.outlineStyle, 'none', 'forced-colors mode should retain a visible keyboard outline')
    assert.ok(Number.parseFloat(forcedFocus.outlineWidth) >= 1)
    assert.notEqual(forcedFocus.outlineColor, 'rgba(0, 0, 0, 0)')
    await page.keyboard.press('Tab')
    const buttonFocus = await page.evaluate(() => ({ tag: document.activeElement?.tagName, outline: getComputedStyle(document.activeElement).outlineStyle }))
    assert.equal(buttonFocus.tag, 'BUTTON')
    assert.notEqual(buttonFocus.outline, 'none')
    await filter.blur()
    const eventRow = page.getByTestId('admin-audit-table')
      .locator(`[data-testid="admin-audit-row"][data-event-id="${event.event_id}"]`)
    const eventTrigger = eventRow.getByTestId('admin-audit-event')
    await eventTrigger.focus()
    await page.keyboard.press('Enter')
    await page.getByTestId('admin-audit-panel').waitFor()
    await assertForcedColorIcon(dialog.getByRole('button', { name: spanish.admin.audit.detail.close }), '[role="dialog"]')
    await waitForEventPanelPosition(page)
    await assertFieldFits(panel.getByTestId('admin-audit-field-target-display-name').locator('dd'), '[role="dialog"]')
    await capture(page, 'a06-audit-long-es-dark-forced-colors-1440.png')
    await page.keyboard.press('Escape')
    await panel.waitFor({ state: 'detached' })
    await page.setViewportSize({ width: 390, height: 960 })
    await assertForcedColorIcon(page.getByRole('button', { name: spanish.admin.navigation.open }), '.app-dashboard')
    assert.deepEqual(evidence.pageErrors, [])
    assert.deepEqual(evidence.consoleErrors, [])
    assert.deepEqual(evidence.failedRequests, [])
    assert.deepEqual(evidence.httpErrors, [])
    await page.close()
  })

  await t.test('mobile, intermediate, desktop, reduced motion, focus-safe breakpoint change and zoom bounds', async (t) => {
    const context = await makeContext('owner', { width: 390, height: 960 })
    t.after(async () => {
      await setPreferences(context, { locale: 'en', theme: 'light' })
      await context.close()
    })
    await setPreferences(context, { locale: 'en', theme: 'light' })
    const page = await context.newPage()
    const evidence = diagnostics(page)
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await page.goto(`${origin}/admin/audit`, { waitUntil: 'domcontentloaded', timeout: 30_000 })
    await page.getByTestId('admin-audit-page').waitFor()
    await page.waitForFunction(() => {
      const refresh = document.querySelector('[data-testid="admin-audit-refresh"]')
      return refresh instanceof HTMLButtonElement && !refresh.disabled
    })
    assert.equal(await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches), true)
    assert.equal(await page.locator('body').getAttribute('data-admin-theme'), 'light')

    const auditDetails = page.getByTestId('admin-audit-cards').getByTestId('admin-audit-event').first()
    await auditDetails.press('Enter')
    const eventPanel = page.locator('.admin-event-panel')
    await eventPanel.waitFor()
    for (const surface of [eventPanel, page.locator('.admin-event-overlay')]) {
      const duration = await surface.evaluate(element => {
        const style = getComputedStyle(element)
        return [style.animationDuration, style.transitionDuration]
      })
      assert.ok(duration.flatMap(durationMilliseconds).every(milliseconds => milliseconds <= 0.01))
    }
    await page.keyboard.press('Escape')
    await eventPanel.waitFor({ state: 'detached' })

    for (const width of [390, 768, 900, 1024]) {
      await page.setViewportSize({ width, height: 960 })
      await assertNoDocumentOverflow(page, width, 'administrative audit page')
      if (width < 640) {
        await page.getByTestId('admin-audit-cards').waitFor()
        assert.equal(await page.getByTestId('admin-audit-table').isVisible(), false)
      } else {
        await page.getByTestId('admin-audit-table').waitFor()
        const scrollRegion = page.getByRole('region', { name: english.admin.audit.events })
        assert.equal(await scrollRegion.getAttribute('tabindex'), '0')
        const overflow = await scrollRegion.evaluate(element => ({ client: element.clientWidth, scroll: element.scrollWidth, overflowX: getComputedStyle(element).overflowX }))
        if (width >= 768 && width <= 900) {
          assert.ok(overflow.scroll > overflow.client,
            `${width}px should require scrolling inside the locally bounded audit table`)
          assert.ok(['auto', 'scroll'].includes(overflow.overflowX))
        }
        if (overflow.scroll > overflow.client + 1) {
          assert.ok(['auto', 'scroll'].includes(overflow.overflowX), 'wide audit data should scroll within its local region')
          await scrollRegion.focus()
          const previous = await scrollRegion.evaluate(element => element.scrollLeft)
          await scrollRegion.press('ArrowRight')
          await page.waitForFunction(initial => document.querySelector('[data-testid="admin-audit-table"]')?.parentElement?.scrollLeft > initial,
            previous, { timeout: 3_000 })
        }
      }
    }

    let releaseAudit
    let markAudit
    const auditIntercepted = new Promise(resolveIntercepted => { markAudit = resolveIntercepted })
    const auditGate = new Promise(resolveGate => { releaseAudit = resolveGate })
    await page.route('**/api/bff/admin/audit*', async route => {
      const responseBody = await route.fetch()
      markAudit()
      await auditGate
      await route.fulfill({ response: responseBody })
    })
    const refreshPromise = page.getByTestId('admin-audit-refresh').click()
    await Promise.race([auditIntercepted, page.waitForTimeout(15_000).then(() => {
      throw new Error('the real C05 reduced-motion refresh did not reach the controlled response gate')
    })])
    const loading = page.getByTestId('admin-audit-loading')
    await loading.waitFor()
    assert.equal(await loading.getAttribute('role'), 'status')
    const spinner = loading.locator('.animate-spin')
    assert.equal(await spinner.evaluate(element => getComputedStyle(element).animationName), 'none',
      'the administrative loading spinner should stop under reduced motion')
    releaseAudit()
    await refreshPromise
    await page.getByTestId('admin-audit-table').waitFor()
    await page.unroute('**/api/bff/admin/audit*')

    await page.setViewportSize({ width: 1024, height: 960 })
    const open = page.getByRole('button', { name: english.admin.navigation.open })
    await open.focus()
    await page.keyboard.press('Enter')
    const drawer = page.locator('.mobile-nav-drawer')
    await drawer.waitFor({ state: 'visible' })
    const motion = await drawer.evaluate(element => getComputedStyle(element).transitionDuration)
    assert.ok(durationMilliseconds(motion).every(duration => duration <= 0.01),
      'the navigation drawer should honor reduced-motion preference')
    await page.setViewportSize({ width: 1280, height: 960 })
    await drawer.waitFor({ state: 'detached' })
    const desktopToggle = page.getByRole('button', { name: english.admin.navigation.toggle })
    await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Toggle navigation')
    assert.equal(await desktopToggle.evaluate(element => document.activeElement === element), true,
      'closing the mobile drawer at the desktop breakpoint should move focus to the desktop navigation control')
    assert.ok(['true', 'false'].includes(await desktopToggle.getAttribute('aria-expanded')))
    assert.equal(await desktopToggle.getAttribute('aria-controls'), 'main')
    const expanded = await desktopToggle.getAttribute('aria-expanded')
    await desktopToggle.focus()
    await page.keyboard.press('Enter')
    await page.waitForFunction((previous) => document.querySelector('button[aria-label="Toggle navigation"]')
      ?.getAttribute('aria-expanded') !== previous, expanded)
    await assertNoDocumentOverflow(page, 1280, 'desktop administrative audit page')

    await page.setViewportSize({ width: 320, height: 960 })
    await assertNoDocumentOverflow(page, 320, '320 CSS pixel reflow view')
    const mobileTarget = page.getByTestId('admin-audit-cards').getByTestId('admin-audit-card-target').first().locator('dd')
    await assertFieldFits(mobileTarget, 'article')
    await page.getByTestId('admin-audit-cards').waitFor()
    assert.equal(await page.getByTestId('admin-audit-table').isVisible(), false)
    await capture(page, 'a06-audit-en-light-mobile-320.png')

    await page.setViewportSize({ width: 720, height: 960 })
    await page.evaluate(() => { document.documentElement.style.zoom = '200%' })
    await assertNoDocumentOverflow(page, 720, '720px viewport at 200% CSS zoom')
    assert.ok(await page.getByTestId('admin-audit-cards').isVisible()
      || await page.getByTestId('admin-audit-table').isVisible(), 'zoomed content should remain available')
    const zoomedDrawerButton = page.getByRole('button', { name: english.admin.navigation.open })
    await zoomedDrawerButton.focus()
    await page.keyboard.press('Enter')
    await drawer.waitFor({ state: 'visible' })
    await assertNoDocumentOverflow(page, 720, 'zoomed mobile audit view')
    await page.keyboard.press('Escape')
    await drawer.waitFor({ state: 'hidden' })
    await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Open navigation menu')

    await page.evaluate(() => { document.documentElement.style.zoom = '' })
    await page.setViewportSize({ width: 390, height: 960 })
    await page.getByTestId('admin-audit-cards').waitFor()
    const longUsers = await readUsers(context, 'a02-page-38')
    const longUser = longUsers.body.items.find(account => account.email.length >= 60)
    assert.ok(longUser, 'C02 should expose the real synthetic long-email row')
    assert.ok(longUser.email.startsWith('a02-page-38-longcontentsegment') && longUser.email.endsWith('@s05a.test'),
      'the C02 visual test should use only the designated synthetic email')
    const usersPage = await context.newPage()
    const usersEvidence = diagnostics(usersPage)
    const usersResponse = await usersPage.goto(`${origin}/admin/users?search=a02-page-38`, { waitUntil: 'domcontentloaded' })
    assert.equal(usersResponse?.status(), 200)
    await usersPage.getByTestId('admin-users-page').waitFor()
    await usersPage.getByTestId('admin-users-table').waitFor()
    const emailLink = usersPage.getByRole('link', { name: longUser.email, exact: true })
    await emailLink.waitFor()
    assert.equal(await emailLink.innerText(), longUser.email)
    await usersPage.setViewportSize({ width: 390, height: 960 })
    await assertNoDocumentOverflow(usersPage, 390, 'C02 long-email mobile view')
    const usersScrollRegion = usersPage.getByTestId('admin-users-table').locator('..')
    const userTableOverflow = await usersScrollRegion.evaluate(element => ({
      client: element.clientWidth,
      scroll: element.scrollWidth,
      overflowX: getComputedStyle(element).overflowX,
      tabIndex: element.getAttribute('tabindex'),
    }))
    assert.equal(userTableOverflow.tabIndex, '0')
    assert.ok(userTableOverflow.scroll > userTableOverflow.client)
    assert.ok(['auto', 'scroll'].includes(userTableOverflow.overflowX))
    await usersScrollRegion.focus()
    const beforeScroll = await usersScrollRegion.evaluate(element => element.scrollLeft)
    await usersScrollRegion.press('ArrowRight')
    await usersPage.waitForFunction(initial => document.querySelector('[data-testid="admin-users-table"]')?.parentElement?.scrollLeft > initial,
      beforeScroll, { timeout: 3_000 })
    await usersScrollRegion.evaluate(element => { element.scrollLeft = 0 })
    await capture(usersPage, 'a06-users-long-email-en-light-390.png')
    await emailLink.press('Enter')
    await usersPage.waitForURL(`**/admin/users/${longUser.user_id}**`)
    const detailEmail = usersPage.getByTestId('admin-user-detail-email')
    await detailEmail.waitFor()
    assert.equal(await detailEmail.innerText(), longUser.email)
    assert.ok(await detailEmail.evaluate(element => element.scrollWidth <= element.clientWidth + 1),
      'a long account email should wrap inside the profile field')
    await assertNoDocumentOverflow(usersPage, 390, 'long-email account detail')
    assert.deepEqual(usersEvidence.pageErrors, [])
    assert.deepEqual(usersEvidence.consoleErrors, [])
    assert.deepEqual(usersEvidence.httpErrors, [])
    await usersPage.close()

    const ordinary = await makeContext('user', { width: 390, height: 960 })
    t.after(() => ordinary.close())
    const ordinaryPage = await ordinary.newPage()
    t.after(() => ordinaryPage.close())
    const ordinaryEvidence = diagnostics(ordinaryPage)
    const discovery = ordinaryPage.waitForResponse(response =>
      new URL(response.url()).pathname === '/api/bff/admin/context')
    await ordinaryPage.goto(`${origin}/dashboard`, { waitUntil: 'domcontentloaded' })
    await ordinaryPage.locator('.app-dashboard').waitFor()
    assert.equal((await discovery).status(), 403)
    assert.equal(await ordinaryPage.locator('body').getAttribute('data-admin-theme'), null)
    assert.doesNotMatch(await ordinaryPage.locator('body').evaluate(element =>
      getComputedStyle(element).getPropertyValue('--color-navigation-surface').trim()), /^#(?:000|000000)$/i)
    await ordinaryPage.getByRole('button', { name: 'Open navigation menu' }).click()
    await ordinaryPage.locator('.mobile-nav-drawer').waitFor()
    await ordinaryPage.getByRole('link', { name: 'Dashboard', exact: true }).waitFor()
    assert.equal(await ordinaryPage.getByRole('link', { name: 'Audit log', exact: true }).count(), 0)
    assert.deepEqual(ordinaryEvidence.pageErrors, [])
    assert.ok(ordinaryEvidence.consoleErrors.length <= 1)
    assert.ok(ordinaryEvidence.consoleErrors.every(line => /Failed to load resource.*403/i.test(line)))
    assert.deepEqual(ordinaryEvidence.failedRequests, [])
    assert.deepEqual(ordinaryEvidence.httpErrors, [{ path: '/api/bff/admin/context', status: 403 }])
    assert.deepEqual(evidence.pageErrors, [])
    assert.deepEqual(evidence.consoleErrors, [])
    assert.deepEqual(evidence.failedRequests, [])
    assert.deepEqual(evidence.httpErrors, [])
    await page.close()
  })

  await t.test('account detail and C04 keep local table and card layouts at intermediate widths', async (t) => {
    const context = await makeContext('owner', { width: 768, height: 960 })
    t.after(() => context.close())
    await setPreferences(context, { locale: 'en', theme: 'light' })
    const target = fixtures.sessionTargetId
    const response = await context.request.get(`${origin}/api/bff/admin/users/${target}/sessions?limit=20&offset=0`)
    assert.equal(response.status(), 200)
    const expected = await response.json()
    assert.equal(expected.items.length, 20)
    const page = await context.newPage()
    const evidence = diagnostics(page)
    const document = await page.goto(`${origin}/admin/users/${target}`, { waitUntil: 'domcontentloaded' })
    assert.equal(document.status(), 200)
    await page.getByTestId('admin-user-detail-email').waitFor()
    const table = page.getByTestId('admin-user-sessions-table')
    const cards = page.getByTestId('admin-user-sessions-cards')
    await table.waitFor()
    assert.equal(await table.locator('tbody tr').count(), 20)
    assert.equal(await table.locator('tbody tr').first().locator('time').first().getAttribute('datetime'), expected.items[0].created_at)
    await assertNoDocumentOverflow(page, 768, 'intermediate account and sessions detail')
    await capture(page, 'a06-account-sessions-en-light-768.png')
    await page.setViewportSize({ width: 640, height: 960 })
    const region = await table.evaluate(element => ({
      width: element.clientWidth,
      scroll: element.scrollWidth,
      overflowX: getComputedStyle(element).overflowX,
    }))
    assert.ok(region.scroll > region.width)
    assert.ok(['auto', 'scroll'].includes(region.overflowX))
    await table.focus()
    await table.press('ArrowRight')
    await page.waitForFunction(() => document.querySelector('[data-testid="admin-user-sessions-table"]')?.scrollLeft > 0)
    await assertNoDocumentOverflow(page, 640, 'C04 table local scroll')
    await page.setViewportSize({ width: 390, height: 960 })
    await cards.waitFor()
    assert.equal(await table.isVisible(), false)
    assert.equal(await cards.locator('article').count(), 20)
    await assertNoDocumentOverflow(page, 390, 'C04 mobile cards')
    assert.deepEqual(evidence.pageErrors, [])
    assert.deepEqual(evidence.consoleErrors, [])
    assert.deepEqual(evidence.failedRequests, [])
    assert.deepEqual(evidence.httpErrors, [])
    await page.close()
  })
})
