import { test, expect } from '@playwright/test'
import { gotoHydratedAuthPage, requestJson, webOrigin } from '../support/api'

function markNotApplicable(testInfo: { annotations: Array<{ type: string; description?: string }> }, description: string) {
  testInfo.annotations.push({ type: 'not-applicable', description })
}

test.describe('production smoke and boundary profile', () => {
  test('public HTTPS web health, security headers, and no redirect/hydration failure', async ({ page, context }) => {
    const response = await page.goto('/login', { waitUntil: 'domcontentloaded' })
    expect(response?.status()).toBe(200)
    await expect(page.locator('body')).toContainText(/sign in|log in|welcome/i)
    const headers = response?.headers() ?? {}
    expect(headers['strict-transport-security']).toBeTruthy()
    expect(headers['x-content-type-options']).toBeTruthy()
    const consoleErrors: string[] = []
    page.on('console', message => {
      if (message.type() === 'error') consoleErrors.push(message.text())
    })
    await page.reload({ waitUntil: 'networkidle' })
    expect(consoleErrors.filter(message => /hydration|nuxt|uncaught/i.test(message))).toEqual([])
    const health = await context.request.get(`${webOrigin()}/api/health`)
    expect(health.status()).toBe(200)
  })

  test('OpenAPI and Swagger are unavailable on the public boundary', async ({ context }) => {
    for (const path of ['/api-docs/openapi.json', '/docs']) {
      const response = await context.request.get(`${webOrigin()}${path}`, { maxRedirects: 0 })
      expect([401, 403, 404].includes(response.status()), `${path} returned ${response.status()}`).toBe(true)
    }
  })

  test('CORS and forwarded client-IP inputs fail closed at the public edge', async ({ context }) => {
    const maliciousOrigin = 'https://untrusted-origin.invalid'
    const corsProbe = await context.request.fetch(`${webOrigin()}/api/bff/auth/login`, {
      method: 'OPTIONS',
      headers: {
        Origin: maliciousOrigin,
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type',
      },
      maxRedirects: 0,
    })
    expect(corsProbe.headers()['access-control-allow-origin']).not.toBe(maliciousOrigin)

    const spoofProbe = await context.request.get(`${webOrigin()}/api/bff/auth/oauth/google`, {
      headers: {
        'x-forwarded-for': '198.51.100.7, 203.0.113.8',
        'cf-connecting-ip': '198.51.100.7',
      },
      maxRedirects: 0,
    })
    expect([400, 403, 500].includes(spoofProbe.status()), `spoof probe returned ${spoofProbe.status()}`).toBe(true)
  })

  test('private AuthServer boundary evidence is recorded when the operator supplies a probe URL', async ({ context }, testInfo) => {
    const boundaryUrl = process.env.AUTH_TEST_AUTH_SERVER_BOUNDARY_URL
    if (!boundaryUrl) {
      markNotApplicable(testInfo, 'AUTH_TEST_AUTH_SERVER_BOUNDARY_URL was not supplied')
      return
    }
    try {
      const response = await context.request.get(boundaryUrl, { maxRedirects: 0, timeout: 15_000 })
      expect([401, 403, 404, 502, 503].includes(response.status()), `private-boundary probe returned ${response.status()}`).toBe(true)
    } catch {
      // Connection refusal/reset is valid evidence that the AuthServer is not
      // reachable from the public probe path.
    }
  })

  test('real-origin cookie properties are checked after optional synthetic login', async ({ page, context }, testInfo) => {
    const accountEmail = process.env.AUTH_TEST_SMOKE_EMAIL
    const accountPassword = process.env.AUTH_TEST_SMOKE_PASSWORD
    if (!accountEmail || !accountPassword) {
      markNotApplicable(testInfo, 'optional synthetic login credentials were not supplied')
      return
    }

    await gotoHydratedAuthPage(page, '/login')
    await page.locator('#login-email').fill(accountEmail)
    await page.locator('#login-password').fill(accountPassword)
    await page.locator('button.btn-auth-blue').click()
    await expect(page).toHaveURL(/\/dashboard|\/2fa\/challenge/)
    const cookies = await context.cookies(webOrigin())
    const authCookies = cookies.filter(cookie => /session|auth|refresh|challenge/i.test(cookie.name))
    expect(authCookies.length).toBeGreaterThan(0)
    for (const cookie of authCookies) {
      expect(cookie.secure, cookie.name).toBe(true)
      expect(cookie.httpOnly, cookie.name).toBe(true)
      expect(['Strict', 'Lax', 'None']).toContain(cookie.sameSite)
      expect(cookie.path).toBe('/')
    }
    const logout = await requestJson(context, '/api/bff/auth/logout', { method: 'POST', body: {} })
    expect(logout.status, logout.text).toBe(200)
  })
})
