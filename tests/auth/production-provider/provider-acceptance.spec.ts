import { test, expect, type BrowserContext, type Page } from '@playwright/test'
import { bodyString, gotoHydratedAuthPage, requestJson } from '../support/api'
import { SyntheticMailboxAdapter } from '../support/mailbox-adapter'
import { secretFromOtpUri, totp } from '../support/totp'

function markNotApplicable(testInfo: { annotations: Array<{ type: string; description?: string }> }, description: string) {
  testInfo.annotations.push({ type: 'not-applicable', description })
}

test.describe.serial('production provider acceptance profile', () => {
  let mailbox: SyntheticMailboxAdapter | undefined
  let context: BrowserContext
  let page: Page
  let email: string
  let password: string
  let resetPassword: string
  let totpSecret: string

  async function post(path: string, body?: unknown) {
    return requestJson(context, path, { method: 'POST', body })
  }

  async function fillEmailVerificationCode(code: string) {
    const completion = page.waitForURL(/\/dashboard/, { timeout: 120_000 })
    for (const [index, character] of [...code].entries()) {
      await page.locator(`#email-verification-code-${index + 1}`).fill(character)
    }
    await completion
  }

  async function bffLogin(candidate: string) {
    const login = await post('/api/bff/auth/login', { email, password: candidate })
    expect(login.status, login.text).toBe(200)
    return login
  }

  async function completeTotpChallenge(code = totp(totpSecret)) {
    const challenge = await post('/api/bff/auth/2fa/challenge', { code })
    expect(challenge.status, challenge.text).toBe(200)
    expect(challenge.body).toMatchObject({ authenticated: true })
  }

  async function clickGoogleAndCompleteProviderLogin(): Promise<'dashboard' | 'challenge'> {
    await gotoHydratedAuthPage(page, '/login')
    await page.getByRole('button', { name: /google/i }).click()
    const mode = process.env.AUTH_TEST_GOOGLE_LOGIN_MODE || 'manual'
    if (mode === 'automated') {
      const googleEmail = process.env.AUTH_TEST_GOOGLE_EMAIL
      const googlePassword = process.env.AUTH_TEST_GOOGLE_PASSWORD
      if (!googleEmail || !googlePassword) {
        throw new Error('automated Google acceptance requires AUTH_TEST_GOOGLE_EMAIL and AUTH_TEST_GOOGLE_PASSWORD')
      }
      await page.waitForURL(/accounts\.google\.com/, { timeout: 60_000 })
      await page.locator('input[type="email"]').fill(googleEmail)
      await page.getByRole('button', { name: /next/i }).click()
      await page.locator('input[type="password"]').fill(googlePassword)
      await page.getByRole('button', { name: /next/i }).click()
      const consent = page.getByRole('button', { name: /allow|continue/i })
      if (await consent.isVisible({ timeout: 5_000 }).catch(() => false)) await consent.click()
    } else if (mode !== 'manual') {
      throw new Error('AUTH_TEST_GOOGLE_LOGIN_MODE must be automated or manual')
    }
    await page.waitForURL(/\/dashboard|\/2fa\/challenge|\/login\?error=oauth/, { timeout: 300_000 })
    if (page.url().includes('/2fa/challenge')) return 'challenge'
    if (page.url().includes('/dashboard')) return 'dashboard'
    throw new Error('real Google OAuth did not reach an authenticated callback')
  }

  test.beforeAll(async ({ browser }) => {
    context = await browser.newContext()
    page = await context.newPage()
    if (process.env.AUTH_TEST_MAILBOX_API_URL && process.env.AUTH_TEST_MAILBOX_TOKEN) {
      mailbox = new SyntheticMailboxAdapter()
    }
    email = process.env.AUTH_TEST_ACCOUNT_EMAIL!
    password = process.env.AUTH_TEST_ACCOUNT_PASSWORD!
    resetPassword = process.env.AUTH_TEST_ACCOUNT_NEW_PASSWORD!
  })

  test.afterAll(async () => {
    await context?.close()
  })

  test('real registration, mailbox verification, password reset, login, and session lifecycle', async () => {
    if (!mailbox) {
      if (process.env.AUTH_TEST_MANUAL_PROVIDER_ACCEPTANCE === 'true') {
        test.info().annotations.push({
          type: 'not-applicable',
          description: 'synthetic mailbox unavailable; manual provider acceptance was explicitly selected',
        })
        return
      }
      throw new Error('synthetic mailbox is required for automated production-provider acceptance')
    }
    const registrationStarted = Date.now()
    await gotoHydratedAuthPage(page, '/register')
    await page.locator('#register-first-name').fill('Atlas')
    await page.locator('#register-last-name').fill('Provider')
    await page.locator('#register-email').fill(email)
    await page.locator('#register-password').fill(password)
    const registerButton = page.locator('button.btn-auth-blue')
    await expect(registerButton).toBeEnabled({ timeout: 120_000 })
    await registerButton.click()
    await expect(page).toHaveURL(/\/login(?:\?|$)/)
    await gotoHydratedAuthPage(page, '/login')

    const verificationCode = await mailbox.waitForCode(email, 'email_verification', registrationStarted)
    await page.locator('#login-email').fill(email)
    await page.locator('#login-password').fill(password)
    await page.locator('button.btn-auth-blue').click()
    await expect(page).toHaveURL(/\/email-verification\/challenge/)
    await fillEmailVerificationCode(verificationCode)
    await expect(page).toHaveURL(/\/dashboard/)

    const verifiedMe = await requestJson(context, '/api/bff/auth/me')
    expect(verifiedMe.status, verifiedMe.text).toBe(200)
    expect(verifiedMe.body).toMatchObject({ user: { email } })
    await page.reload()
    await expect(page).toHaveURL(/\/dashboard/)

    await post('/api/bff/auth/logout', {})
    await page.goto('/forgot-password', { waitUntil: 'networkidle' })
    await page.locator('#forgot-email').fill(email)
    await page.locator('button.btn-cream').click()
    await expect(page.locator('#reset-code')).toBeVisible()
    const resetCode = await mailbox.waitForCode(email, 'password_reset', Date.now() - 180_000)
    await page.locator('#reset-code').fill(resetCode)
    await page.locator('button.btn-cream').click()
    await expect(page.locator('#reset-new-password')).toBeVisible()
    await page.locator('#reset-new-password').fill(resetPassword)
    await page.locator('#reset-confirm-password').fill(resetPassword)
    await page.locator('button.btn-cream').click()
    await expect(page).toHaveURL(/\/login\?reset=success/)

    const login = await bffLogin(resetPassword)
    expect(login.body).toMatchObject({ authenticated: true })
    await page.goto('/dashboard')
    await expect(page).toHaveURL(/\/dashboard/)
    const logout = await post('/api/bff/auth/logout', {})
    expect(logout.status, logout.text).toBe(200)
  })

  test('real Google OAuth PKCE/nonce/ID-token callback and OAuth plus TOTP challenge', async ({}, testInfo) => {
    const capabilities = await requestJson(context, '/api/bff/auth/oauth/capabilities')
    expect(capabilities.status, capabilities.text).toBe(200)
    const googleEnabled = capabilities.body
      && typeof capabilities.body === 'object'
      && (capabilities.body as Record<string, unknown>).google_oauth_enabled === true
    if (!googleEnabled) {
      if (process.env.AUTH_TEST_GOOGLE_DISABLED !== 'true') {
        throw new Error('Google OAuth is disabled but AUTH_TEST_GOOGLE_DISABLED=true was not declared')
      }
      markNotApplicable(testInfo, 'Google OAuth is explicitly disabled for this target')
      return
    }

    const firstResult = await clickGoogleAndCompleteProviderLogin()
    if (firstResult === 'challenge') {
      await completeTotpChallenge()
    } else {
      const status = await requestJson(context, '/api/bff/security/2fa-status')
      if (status.status !== 200 || !(status.body as { enabled?: boolean }).enabled) {
        const enroll = await post('/api/bff/auth/2fa/enroll')
        expect(enroll.status, enroll.text).toBe(200)
        totpSecret = secretFromOtpUri(bodyString(enroll.body, 'uri')!)
        const confirm = await post('/api/bff/auth/2fa/confirm', { code: totp(totpSecret) })
        expect(confirm.status, confirm.text).toBe(200)
      } else {
        throw new Error('Google account already has 2FA enabled but no test TOTP secret is available')
      }
    }

    const postAuthStatus = await requestJson(context, '/api/bff/auth/me')
    expect(postAuthStatus.status, postAuthStatus.text).toBe(200)
    await post('/api/bff/auth/logout', {})

    const secondResult = await clickGoogleAndCompleteProviderLogin()
    expect(secondResult).toBe('challenge')
    await completeTotpChallenge()
    const finalMe = await requestJson(context, '/api/bff/auth/me')
    expect(finalMe.body).toHaveProperty('user')
    await post('/api/bff/auth/logout', {})
  })
})
