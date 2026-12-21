import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'

const origin = new URL(process.env.WEB_LOGIN_TEST_ORIGIN ?? 'http://127.0.0.1:43987')
assert.equal(origin.protocol, 'http:')
assert.ok(['127.0.0.1', 'localhost', '[::1]'].includes(origin.hostname))
assert.equal(origin.href, origin.origin + '/')

let browser
before(async () => {
  browser = await chromium.launch({
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium',
  })
})
after(async () => { await browser?.close() })

async function useLoginPage(options, check) {
  const context = await browser.newContext({ locale: 'en-US', ...options })
  try {
    const page = await context.newPage()
    const response = await page.goto(new URL('/login', origin).href)
    assert.equal(response?.status(), 200)
    await check(page)
  } finally {
    await context.close()
  }
}

async function fillCredentials(page) {
  await page.locator('#login-email').fill('login-regression@example.test')
  await page.locator('#login-password').fill('Synthetic-Login-Regression-1!')
}

for (const width of [1440, 390]) {
  test(`SSR login prevents native submission and exposes one heading at ${width}px`, async () => {
    await useLoginPage({ javaScriptEnabled: false, viewport: { width, height: 900 } }, async (page) => {
      const form = page.locator('form').filter({ has: page.locator('#login-email') })
      const submit = form.locator('button[type=submit]')
      await expect(form).toHaveAttribute('method', 'post')
      await expect(submit).toBeDisabled()
      await expect(page.getByRole('heading', { level: 1 })).toHaveCount(1)
      await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in to your account')
      for (const selector of ['#login-email', '#login-password']) {
        const input = page.locator(selector)
        assert.ok(await input.evaluate(element => element.labels.length > 0))
        await input.focus()
        await expect(input).toBeFocused()
      }

      let navigations = 0
      let authenticationRequests = 0
      page.on('request', (request) => {
        if (request.isNavigationRequest()) navigations++
        if (new URL(request.url()).pathname === '/api/bff/auth/login') authenticationRequests++
      })
      await fillCredentials(page)
      await page.locator('#login-password').press('Enter')
      const bounds = await submit.boundingBox()
      assert.ok(bounds)
      await page.mouse.click(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2)
      // Keep observing after both input events to catch a deferred document request
      await page.waitForTimeout(150)
      assert.equal(navigations, 0)
      assert.equal(authenticationRequests, 0)
      assert.ok(new URL(page.url()).search === '')
    })
  })
}

for (const action of ['click', 'Enter']) {
  test(`hydrated login sends one JSON POST after ${action}`, async () => {
    await useLoginPage({}, async (page) => {
      const requests = []
      let attemptedNavigation = false
      page.on('request', (request) => {
        if (request.isNavigationRequest()) attemptedNavigation = true
      })
      await page.route('**/api/bff/auth/login', async (route) => {
        const request = route.request()
        requests.push({
          method: request.method(),
          json: request.headers()['content-type']?.includes('application/json') === true,
        })
        await route.fulfill({ status: 401, json: { statusCode: 401, statusMessage: 'UNAUTHORIZED' } })
      })
      const submit = page.locator('form button[type=submit]')
      await expect(submit).toBeEnabled()
      await fillCredentials(page)
      const response = page.waitForResponse(candidate => new URL(candidate.url()).pathname === '/api/bff/auth/login')
      if (action === 'click') await submit.click()
      else await page.locator('#login-password').press('Enter')
      assert.equal((await response).status(), 401)
      await expect(page.getByRole('alert').filter({ hasText: /invalid|incorrect/i })).toBeVisible()
      assert.deepEqual(requests, [{ method: 'POST', json: true }])
      assert.equal(attemptedNavigation, false)
      assert.ok(new URL(page.url()).search === '')
    })
  })
}
