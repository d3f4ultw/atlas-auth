import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium, expect } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const repositoryRoot = resolve(process.cwd(), '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const screenshotPath = resolve(privateRoot, 's06a-a01-admin-desktop.png')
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

async function makeContext(label) {
  const value = fixture(label)
  const token = await encode({
    secret,
    token: {
      user: { id: value.id, email: `${label}@s05a.test` },
      tokens: { accessToken: value.access, refreshToken: value.refresh },
    },
    maxAge: 3600,
  })
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 } })
  await context.addCookies([{
    name: cookieName,
    value: token,
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

async function setPreferences(page, preferences) {
  const response = await page.request.patch(new URL('/api/bff/preferences', origin).href, {
    data: preferences,
    headers: { origin },
  })
  assert.equal(response.status(), 200, 'The real preferences BFF should persist the test identity settings')
}

async function openRoute(context, route, width = 1440) {
  const page = await context.newPage()
  await page.setViewportSize({ width, height: 960 })
  await page.emulateMedia({ reducedMotion: 'reduce' })
  const pageErrors = []
  const hydrationErrors = []
  page.on('pageerror', error => pageErrors.push(error.message))
  page.on('console', (message) => {
    if (message.type() === 'error' && /hydration|hydrated|server rendered/i.test(message.text())) {
      hydrationErrors.push(message.text())
    }
  })
  const response = await page.goto(new URL(route, origin).href, {
    waitUntil: 'domcontentloaded',
    timeout: 30_000,
  })
  assert.ok(response?.ok(), `The ${route} document should load successfully`)
  if (route.startsWith('/admin/')) {
    await page.locator('[data-a01-route]').waitFor({ timeout: 20_000 })
  } else {
    await page.locator('.app-dashboard').waitFor({ timeout: 20_000 })
    await page.locator('.nav-sidebar').waitFor({ timeout: 20_000 })
  }
  return { page, pageErrors, hydrationErrors }
}

before(async () => {
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48, 'The test-only Auth.js secret must be ephemeral and sufficiently long')
  for (const label of ['owner', 'admin', 'support', 'user']) fixture(label)
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('A01 real administrative navigation, scoped themes, localization, and drawer', { timeout: 180_000 }, async (t) => {
  await t.test('role capabilities and section metadata select available navigation', async (t) => {
    const admin = await makeContext('admin')
    const owner = await makeContext('owner')
    const support = await makeContext('support')
    const user = await makeContext('user')
    t.after(async () => Promise.all([owner.close(), admin.close(), support.close(), user.close()]))

    const ownerPage = await openRoute(owner, '/admin/a01-users')
    t.after(() => ownerPage.page.close())
    await ownerPage.page.getByRole('link', { name: 'Users', exact: true }).waitFor()
    await ownerPage.page.getByRole('link', { name: 'Audit log', exact: true }).waitFor()

    const adminPage = await openRoute(admin, '/admin/a01-users')
    t.after(() => adminPage.page.close())
    const usersLink = adminPage.page.getByRole('link', { name: 'Users', exact: true })
    const auditLink = adminPage.page.getByRole('link', { name: 'Audit log', exact: true })
    await usersLink.waitFor()
    await auditLink.waitFor()
    assert.equal(await usersLink.getAttribute('aria-current'), 'page')
    await auditLink.click()
    await adminPage.page.locator('[data-a01-route="audit"]').waitFor()
    assert.equal(await adminPage.page.getByRole('link', { name: 'Audit log', exact: true }).getAttribute('aria-current'), 'page')

    const supportPage = await openRoute(support, '/admin/a01-users')
    t.after(() => supportPage.page.close())
    await supportPage.page.getByRole('link', { name: 'Users', exact: true }).waitFor()
    assert.equal(await supportPage.page.getByRole('link', { name: 'Audit log', exact: true }).count(), 0)
    const supportAudit = await supportPage.page.goto(new URL('/admin/a01-audit', origin).href, {
      waitUntil: 'domcontentloaded',
      timeout: 30_000,
    })
    assert.equal(supportAudit?.status(), 403, 'Support must receive a real forbidden response for the audit route')
    const supportAuditHtml = await supportAudit.text()
    assert.ok(!supportAuditHtml.includes('data-a01-route="audit"'))
    assert.ok(!supportAuditHtml.includes('data-admin-theme'))
    assert.equal(await supportPage.page.locator('[data-a01-route="audit"]').count(), 0,
      'Support must be denied the audit route without its capability')

    const userPage = await openRoute(user, '/dashboard')
    t.after(() => userPage.page.close())
    assert.equal(await userPage.page.getByRole('link', { name: 'Users', exact: true }).count(), 0)
    assert.equal(await userPage.page.getByRole('link', { name: 'Audit log', exact: true }).count(), 0)
    assert.equal(await userPage.page.locator('body').getAttribute('data-admin-theme'), null)
    const ordinaryAuth = await userPage.page.request.get(new URL('/api/bff/auth/me', origin).href)
    assert.equal(ordinaryAuth.status(), 200)
    assert.equal((await ordinaryAuth.json()).user.id, fixture('user').id,
      'The ordinary authenticated session must remain valid')
    const userAdmin = await userPage.page.goto(new URL('/admin/a01-users', origin).href, {
      waitUntil: 'domcontentloaded',
      timeout: 30_000,
    })
    assert.equal(userAdmin?.status(), 403, 'An ordinary authenticated user must receive a real forbidden response')
    const userAdminHtml = await userAdmin.text()
    assert.ok(!userAdminHtml.includes('data-a01-route="users"'))
    assert.ok(!userAdminHtml.includes('data-admin-theme'))
    assert.equal(await userPage.page.locator('[data-a01-route="users"]').count(), 0,
      'An ordinary authenticated user must be denied the administrative route')

    const guest = await browser.newContext()
    t.after(() => guest.close())
    const guestAdmission = await guest.request.get(new URL('/api/bff/admin/context', origin).href)
    assert.equal(guestAdmission.status(), 401, 'A guest must be denied administrative context admission')
    const guestPage = await guest.newPage()
    t.after(() => guestPage.close())
    await guestPage.goto(new URL('/admin/a01-users', origin).href, { waitUntil: 'domcontentloaded' })
    await guestPage.waitForURL('**/login')
    assert.equal(await guestPage.locator('[data-a01-route="users"]').count(), 0)
  })

  await t.test('SSR hydration, isolated light and pure-black dark surfaces, and EN/ES labels', async (t) => {
    const context = await makeContext('admin')
    t.after(() => context.close())
    const setup = await openRoute(context, '/admin/a01-users')
    const { page } = setup
    t.after(() => page.close())

    await setPreferences(page, { locale: 'en', theme: 'light' })
    const englishLight = await page.reload({ waitUntil: 'domcontentloaded' })
    const englishLightHtml = await englishLight.text()
    assert.match(englishLightHtml, /data-admin-theme="light"/)
    assert.match(englishLightHtml, /A01 users route/)
    for (const sensitive of [secret, fixture('admin').access, fixture('admin').refresh]) {
      assert.ok(!englishLightHtml.includes(sensitive), 'SSR HTML must not expose test credentials or bearer tokens')
    }
    assert.ok(await page.locator('body').getAttribute('data-admin-theme') !== null)
    assert.equal(await page.getByRole('link', { name: 'Users', exact: true }).count(), 1)
    assert.equal(await page.getByRole('link', { name: 'Audit log', exact: true }).count(), 1)

    const lightSurface = await page.locator('.app-dashboard').evaluate((element) => {
      const style = getComputedStyle(element)
      const sidebar = document.querySelector('.nav-sidebar')
      return {
        background: style.backgroundColor,
        token: getComputedStyle(document.body).getPropertyValue('--color-navigation-surface').trim(),
        sidebar: sidebar ? getComputedStyle(sidebar).backgroundColor : null,
        card: getComputedStyle(document.querySelector('[data-test="a01-theme-card"]')).backgroundColor,
      }
    })
    assert.equal(lightSurface.background, 'rgb(232, 232, 232)')
    assert.equal(lightSurface.token.toLowerCase(), '#e4e4e4')
    assert.equal(lightSurface.sidebar, 'rgb(228, 228, 228)')
    assert.equal(lightSurface.card, 'rgb(239, 239, 239)')

    const lightPrimary = page.locator('[data-test="a01-primary"]')
    assert.equal(await lightPrimary.evaluate(element => getComputedStyle(element).backgroundColor), 'rgb(36, 36, 36)')
    await lightPrimary.hover()
    await expect(lightPrimary).toHaveCSS('background-color', 'rgb(50, 50, 50)')
    await page.mouse.down()
    await expect(lightPrimary).toHaveCSS('background-color', 'rgb(64, 64, 64)')
    await page.mouse.up()
    const lightDisabled = await page.locator('[data-test="a01-disabled-primary"]')
      .evaluate(element => getComputedStyle(element).backgroundColor)
    assert.equal(lightDisabled, 'rgb(213, 213, 213)')
    const lightOutline = await page.locator('[data-test="a01-neutral-outline"]')
      .evaluate(element => getComputedStyle(element).boxShadow)
    const lightInput = await page.locator('input[data-test="a01-neutral-input"]')
      .evaluate(element => getComputedStyle(element).boxShadow)
    assert.match(lightOutline, /129, 129, 129/)
    assert.match(lightInput, /129, 129, 129/)
    await page.mouse.move(1300, 900)
    await page.screenshot({ path: screenshotPath, fullPage: false, animations: 'disabled' })

    await setPreferences(page, { locale: 'es', theme: 'dark' })
    await context.addCookies([{
      name: 'nuxt-color-mode',
      value: 'light',
      url: origin,
      sameSite: 'Lax',
    }])
    const spanishDarkResponse = await page.reload({ waitUntil: 'domcontentloaded' })
    const spanishDark = await spanishDarkResponse.text()
    assert.match(spanishDark, /data-admin-theme="dark"/)
    assert.match(spanishDark, /Usuarios/)
    await page.locator('[data-a01-route="users"]').waitFor()
    await page.getByRole('link', { name: 'Usuarios', exact: true }).waitFor()
    await page.getByRole('link', { name: 'Registro de auditoría', exact: true }).waitFor()
    await expect(page.locator('html')).toHaveClass(/dark/)
    const darkSurface = await page.evaluate(() => ({
      dark: document.documentElement.classList.contains('dark'),
      themeMarker: document.body.getAttribute('data-admin-theme'),
      background: getComputedStyle(document.body).getPropertyValue('--color-background').trim(),
      navigation: getComputedStyle(document.body).getPropertyValue('--color-navigation-surface').trim(),
      panel: getComputedStyle(document.querySelector('.app-dashboard')).backgroundColor,
    }))
    assert.equal(darkSurface.dark, true)
    assert.equal(darkSurface.themeMarker, 'dark')
    assert.match(darkSurface.background, /^#(?:000|000000)$/i)
    assert.match(darkSurface.navigation, /^#(?:000|000000)$/i)
    assert.equal(darkSurface.panel, 'rgb(0, 0, 0)')
    assert.equal(await page.locator('[data-test="a01-theme-card"]').evaluate(element => getComputedStyle(element).backgroundColor), 'rgb(0, 0, 0)')
    assert.equal(await page.locator('.nav-sidebar').evaluate(element => getComputedStyle(element).backgroundColor), 'rgb(0, 0, 0)')

    const darkPrimary = page.locator('[data-test="a01-primary"]')
    assert.equal(await darkPrimary.evaluate(element => getComputedStyle(element).backgroundColor), 'rgb(239, 239, 239)')
    await darkPrimary.hover()
    await expect(darkPrimary).toHaveCSS('background-color', 'rgb(229, 229, 229)')
    await page.mouse.down()
    await expect(darkPrimary).toHaveCSS('background-color', 'rgb(218, 218, 218)')
    await page.mouse.up()
    const darkDisabled = await page.locator('[data-test="a01-disabled-primary"]')
      .evaluate(element => getComputedStyle(element).backgroundColor)
    assert.equal(darkDisabled, 'rgb(52, 52, 52)')
    const darkOutline = await page.locator('[data-test="a01-neutral-outline"]')
      .evaluate(element => getComputedStyle(element).boxShadow)
    const darkInput = await page.locator('input[data-test="a01-neutral-input"]')
      .evaluate(element => getComputedStyle(element).boxShadow)
    assert.match(darkOutline, /102, 102, 102/)
    assert.match(darkInput, /102, 102, 102/)
    await page.mouse.move(1300, 900)

    const ordinary = await makeContext('user')
    t.after(() => ordinary.close())
    const ordinaryPage = await openRoute(ordinary, '/dashboard')
    t.after(() => ordinaryPage.page.close())
    const ordinarySurface = await ordinaryPage.page.evaluate(() => ({
      themeMarker: document.body.hasAttribute('data-admin-theme'),
      navigation: getComputedStyle(document.body).getPropertyValue('--color-navigation-surface').trim(),
    }))
    assert.equal(ordinarySurface.themeMarker, false)
    assert.doesNotMatch(ordinarySurface.navigation, /^#(?:000|000000)$/i)
    assert.deepEqual(setup.pageErrors, [])
    assert.deepEqual(setup.hydrationErrors, [])
    await page.screenshot({ path: resolve(privateRoot, 's06a-a01-admin-dark-es.png'), fullPage: false, animations: 'disabled' })
    await page.locator('[data-test="a01-dashboard-link"]').click()
    await page.waitForURL('**/dashboard')
    await expect(page.getByRole('heading', { name: 'Dashboard', exact: true }).last()).toBeVisible()
    await expect(page.locator('[data-a01-route]')).toHaveCount(0)
    await expect(page.locator('body'), 'Client navigation must remove the scoped theme marker')
      .not.toHaveAttribute('data-admin-theme')
    await expect(page.getByRole('link', { name: /^(Users|Usuarios)$/ })).toHaveAttribute('href', '/admin/a01-users')
    assert.doesNotMatch(await page.locator('body').evaluate(element =>
      getComputedStyle(element).getPropertyValue('--color-navigation-surface').trim()), /^#(?:000|000000)$/i)
  })

  await t.test('390px drawer supports keyboard dismissal, focus restoration, and bounded layout', async (t) => {
    const context = await makeContext('admin')
    t.after(() => context.close())
    const { page } = await openRoute(context, '/admin/a01-users', 390)
    t.after(() => page.close())
    await setPreferences(page, { locale: 'en', theme: 'light' })
    await page.reload({ waitUntil: 'domcontentloaded' })
    await page.locator('[data-a01-route="users"]').waitFor()
    assert.equal(await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches), true)

    const menuButton = page.getByRole('button', { name: 'Open navigation menu' })
    await menuButton.waitFor()
    await expect(menuButton).toBeEnabled()
    await menuButton.focus()
    await page.keyboard.press('Enter')
    const drawer = page.locator('.mobile-nav-drawer')
    await drawer.waitFor({ state: 'visible' })
    assert.equal(await drawer.evaluate(element => getComputedStyle(element).backgroundColor), 'rgb(228, 228, 228)')
    const lightDrawerParts = await drawer.locator('[data-slot="header"], [data-slot="body"], [data-slot="footer"]')
      .evaluateAll(elements => elements.map(element => getComputedStyle(element).backgroundColor))
    assert.ok(lightDrawerParts.length >= 3)
    assert.ok(lightDrawerParts.every(color => color === 'rgb(228, 228, 228)'))
    const lightOverlay = page.locator('.mobile-nav-overlay')
    assert.equal(await lightOverlay.evaluate(element => getComputedStyle(element).position), 'fixed')
    assert.equal(await lightOverlay.evaluate(element => getComputedStyle(element).backgroundColor), 'rgba(0, 0, 0, 0.46)')
    assert.ok(await drawer.evaluate(element => Number.parseFloat(getComputedStyle(element).transitionDuration) <= 0.00001))
    await page.mouse.move(300, 900)
    await page.screenshot({ path: resolve(privateRoot, 's06a-a01-mobile-light-drawer.png'), animations: 'disabled' })
    await page.getByRole('link', { name: 'Users', exact: true }).last().waitFor()
    const drawerControls = drawer.locator('a[href], button:not([disabled])')
    const firstControl = drawerControls.first()
    const lastControl = drawerControls.last()
    await firstControl.focus()
    await page.keyboard.press('Shift+Tab')
    assert.equal(await lastControl.evaluate(element => element === document.activeElement), true,
      'Shift+Tab from the first drawer control must wrap to its last control')
    await lastControl.focus()
    await page.keyboard.press('Tab')
    assert.equal(await firstControl.evaluate(element => element === document.activeElement), true,
      'Tab from the last drawer control must wrap to its first control')
    await page.keyboard.press('Escape')
    await drawer.waitFor({ state: 'hidden' })
    await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Open navigation menu')

    await setPreferences(page, { locale: 'en', theme: 'dark' })
    await page.reload({ waitUntil: 'domcontentloaded' })
    await page.locator('[data-a01-route="users"]').waitFor()
    await page.getByRole('button', { name: 'Open navigation menu' }).click()
    await drawer.waitFor({ state: 'visible' })
    assert.equal(await drawer.evaluate(element => getComputedStyle(element).backgroundColor), 'rgb(0, 0, 0)')
    const darkDrawerParts = await drawer.locator('[data-slot="header"], [data-slot="body"], [data-slot="footer"]')
      .evaluateAll(elements => elements.map(element => getComputedStyle(element).backgroundColor))
    assert.ok(darkDrawerParts.length >= 3)
    assert.ok(darkDrawerParts.every(color => color === 'rgb(0, 0, 0)'))
    assert.equal(await drawer.locator('a[aria-current="page"]').count(), 1)
    await page.screenshot({ path: resolve(privateRoot, 's06a-a01-mobile-dark-drawer.png'), animations: 'disabled' })
    await page.keyboard.press('Escape')
    await drawer.waitFor({ state: 'hidden' })

    const dimensions = await page.evaluate(() => ({
      viewport: window.innerWidth,
      document: document.documentElement.scrollWidth,
      body: document.body.scrollWidth,
    }))
    assert.equal(dimensions.viewport, 390)
    assert.ok(dimensions.document <= dimensions.viewport, 'The mobile document must not overflow horizontally')
    assert.ok(dimensions.body <= dimensions.viewport, 'The mobile body must not overflow horizontally')
    await menuButton.click()
    await expect(drawer).toBeVisible()
    await expect(drawer).toHaveAccessibleName('Navigation')
    await expect(drawer.getByRole('button', { name: 'Close navigation menu' })).toBeVisible()
    await page.setViewportSize({ width: 1440, height: 960 })
    await expect(drawer).toHaveCount(0)
    await expect(page.locator('.nav-sidebar')).toBeVisible()
  })

  await t.test('1440px administrative layout remains within viewport', async (t) => {
    const context = await makeContext('admin')
    t.after(() => context.close())
    const { page } = await openRoute(context, '/admin/a01-users', 1440)
    t.after(() => page.close())
    await setPreferences(page, { locale: 'en', theme: 'dark' })
    await page.reload({ waitUntil: 'domcontentloaded' })
    await expect(page.locator('body')).toHaveAttribute('data-admin-theme', 'dark')
    const dimensions = await page.evaluate(() => ({ viewport: innerWidth, document: document.documentElement.scrollWidth }))
    assert.equal(dimensions.viewport, 1440)
    assert.ok(dimensions.document <= dimensions.viewport, 'The desktop document must not overflow horizontally')
    const sidebar = page.locator('.nav-sidebar')
    await expect(sidebar.getByRole('button', { name: 'Log out', exact: true })).toBeEnabled()
    await expect(sidebar.getByRole('link', { name: 'Users', exact: true }))
      .toHaveCSS('outline-color', 'rgb(102, 102, 102)')
    await page.getByRole('button', { name: 'Toggle navigation' }).click()
    await expect(sidebar).toHaveAttribute('data-collapsed', 'true')
    const audit = sidebar.getByRole('link', { name: 'Audit log', exact: true })
    await expect(audit).toBeVisible()
    await audit.focus()
    await expect(audit).toBeFocused()
    await page.keyboard.press('Enter')
    await page.waitForURL('**/admin/a01-audit')
    await expect(page.locator('[data-a01-route="audit"]')).toBeVisible()
  })
})
