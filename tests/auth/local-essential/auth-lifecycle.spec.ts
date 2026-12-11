import { test, expect, type Browser, type BrowserContext, type Page, type Route } from '@playwright/test'
import { bodyString, gotoHydratedAuthPage, requestJson, webOrigin } from '../support/api'
import { readLocalEmailCode } from '../support/local-email-code'
import { secretFromOtpUri, totp } from '../support/totp'

test.describe.serial('local essential auth profile', () => {
  let browser: Browser
  let context: BrowserContext
  let secondaryContext: BrowserContext | undefined
  let page: Page
  let password: string
  let changedPassword: string
  let email: string
  let totpSecret: string
  let regeneratedRecoveryCode: string

  async function post(path: string, body?: unknown) {
    return requestJson(context, path, { method: 'POST', body })
  }

  async function loginWithPassword(target: BrowserContext, candidate: string) {
    const result = await requestJson(target, '/api/bff/auth/login', {
      method: 'POST',
      body: { email, password: candidate },
    })
    expect(result.status, result.text).toBe(200)
    return result
  }

  async function loginWithTotp(candidate: string) {
    const login = await loginWithPassword(context, candidate)
    expect(login.body).toMatchObject({ requires2fa: true })
    const challenge = await post('/api/bff/auth/2fa/challenge', { code: totp(totpSecret) })
    expect(challenge.status, challenge.text).toBe(200)
    expect(challenge.body).toMatchObject({ authenticated: true })
  }

  async function fillVerificationCode(code: string) {
    const completion = page.waitForURL(/\/dashboard/, { timeout: 120_000 })
    for (const [index, character] of [...code].entries()) {
      await page.locator(`#email-verification-code-${index + 1}`).fill(character)
    }
    await completion
  }

  async function fillTotpCodeOnPage(code: string) {
    await page.waitForLoadState('networkidle')
    await expect(page.locator('#totp-code-1')).toBeVisible()
    const completion = page.waitForURL(/\/dashboard/, { timeout: 120_000 })
    const challengeResponsePromise = page.waitForResponse(
      response => response.request().method() === 'POST'
        && new URL(response.url()).pathname === '/api/bff/auth/2fa/challenge',
      { timeout: 30_000 },
    )
    let releaseChallengeRequest!: () => void
    const challengeRequestGate = new Promise<void>((resolve) => {
      releaseChallengeRequest = resolve
    })
    const challengeRoute = '**/api/bff/auth/2fa/challenge'
    let challengeRequestsHeld = 0
    const continueChallengeRequest = async (route: Route) => {
      if (route.request().method() === 'POST') {
        challengeRequestsHeld += 1
        await challengeRequestGate
      }
      await route.continue()
    }

    // Keep real verification pending until the digit assertions finish
    await page.route(challengeRoute, continueChallengeRequest)
    try {
      for (const [index, character] of [...code].entries()) {
        const input = page.locator(`#totp-code-${index + 1}`)
        await expect(input).toBeEnabled()
        await input.fill(character)
        expect((await input.inputValue()) === character).toBe(true)
      }
      const renderedDigits = await Promise.all(
        [...code].map((_, index) => page.locator(`#totp-code-${index + 1}`).inputValue()),
      )
      expect(renderedDigits.every((digit, index) => digit === [...code][index])).toBe(true)

      releaseChallengeRequest()

      const challengeResponse = await challengeResponsePromise
      expect(challengeRequestsHeld).toBe(1)
      const challengeBody = await challengeResponse.json() as { authenticated?: unknown }
      const alertVisible = await page.getByRole('alert').isVisible().catch(() => false)
      expect({
        status: challengeResponse.status(),
        authenticated: challengeBody.authenticated === true,
        alertVisible,
      }).toEqual({ status: 200, authenticated: true, alertVisible: false })
      await completion
    } finally {
      releaseChallengeRequest()
      await page.unroute(challengeRoute, continueChallengeRequest)
    }
  }

  test.beforeAll(async ({ browser: browserFixture }: { browser: Browser }) => {
    browser = browserFixture
    context = await browser.newContext()
    page = await context.newPage()
    const runId = process.env.AUTH_TEST_RUN_ID || `${Date.now()}`
    email = process.env.AUTH_TEST_EMAIL || `atlas-auth-${runId}@example.test`
    password = `AtlasLocal-${runId}-Aa1!`
    changedPassword = `AtlasChanged-${runId}-Bb2!`
  })

  test.afterAll(async () => {
    await secondaryContext?.close()
    await context?.close()
  })

  test('registration, email verification, neutral duplicate, reload, logout, refresh, reset, and password session invalidation', async () => {
    await gotoHydratedAuthPage(page, '/register')
    await page.locator('#register-first-name').fill('Atlas')
    await page.locator('#register-last-name').fill('Essential')
    await page.locator('#register-email').fill(email)
    await page.locator('#register-password').fill(password)
    await page.locator('button.btn-auth-blue').click()
    await expect(page).toHaveURL(/\/email-verification\/challenge/)

    const verificationCode = await readLocalEmailCode(email, 'email_verification')
    await fillVerificationCode(verificationCode)
    await expect(page).toHaveURL(/\/dashboard/)

    // Regression probes: both protected pages must resolve their SSR-owned
    // bootstrap data on the first direct load and on an immediate F5.
    await page.goto('/profile/authentication', { waitUntil: 'networkidle' })
    await expect(page.getByRole('alert')).toHaveCount(0)
    await expect(page.getByRole('button', { name: /add|delete/i })).toBeVisible()
    await page.reload({ waitUntil: 'networkidle' })
    await expect(page.getByRole('alert')).toHaveCount(0)
    await expect(page.getByRole('button', { name: /add|delete/i })).toBeVisible()

    await page.goto('/profile/sessions', { waitUntil: 'networkidle' })
    await expect(page.getByText(/current session/i).first()).toBeVisible()
    await expect(page.getByRole('alert')).toHaveCount(0)
    await page.reload({ waitUntil: 'networkidle' })
    await expect(page.getByText(/current session/i).first()).toBeVisible()
    await expect(page.getByRole('alert')).toHaveCount(0)

    const meAfterVerification = await requestJson(context, '/api/bff/auth/me')
    expect(meAfterVerification.status, meAfterVerification.text).toBe(200)
    expect(meAfterVerification.body).toMatchObject({ user: { email } })
    await page.reload()
    await expect(page).toHaveURL(/\/profile\/sessions/)

    const duplicate = await post('/api/bff/auth/register', {
      firstName: 'Atlas',
      lastName: 'Duplicate',
      email,
      password,
    })
    expect(duplicate.status, duplicate.text).toBe(202)
    expect(duplicate.body).toMatchObject({ status: 'accepted' })

    const logout = await post('/api/bff/auth/logout', {})
    expect(logout.status, logout.text).toBe(200)
    expect(logout.body).toMatchObject({ status: 'ok' })

    await gotoHydratedAuthPage(page, '/login')
    await page.locator('#login-email').fill(email)
    await page.locator('#login-password').fill(password)
    await page.locator('button.btn-auth-blue').click()
    await expect(page).toHaveURL(/\/dashboard/)
    const refresh = await post('/api/bff/auth/refresh', {})
    expect(refresh.status, refresh.text).toBe(200)
    expect(refresh.body).toMatchObject({ status: 'ok' })
    const meAfterRefresh = await requestJson(context, '/api/bff/auth/me')
    expect(meAfterRefresh.body).toMatchObject({ user: { email } })

    await post('/api/bff/auth/logout', {})
    await page.goto('/forgot-password', { waitUntil: 'networkidle' })
    await page.locator('#forgot-email').fill(email)
    await page.locator('button.btn-cream').click()
    await expect(page.locator('#reset-code')).toBeVisible()
    const resetCode = await readLocalEmailCode(email, 'password_reset')
    await page.locator('#reset-code').fill(resetCode)
    await page.locator('button.btn-cream').click()
    await expect(page.locator('#reset-new-password')).toBeVisible()
    await page.locator('#reset-new-password').fill(changedPassword)
    await page.locator('#reset-confirm-password').fill(changedPassword)
    await page.locator('button.btn-cream').click()
    await expect(page).toHaveURL(/\/login\?reset=success/)

    const primaryLogin = await loginWithPassword(context, changedPassword)
    expect(primaryLogin.body).toMatchObject({ authenticated: true })
    secondaryContext = await browser.newContext()
    const secondaryLogin = await loginWithPassword(secondaryContext, changedPassword)
    expect(secondaryLogin.body).toMatchObject({ authenticated: true })

    const passwordChange = await post('/api/bff/auth/change-password', {
      currentPassword: changedPassword,
      newPassword: password,
    })
    expect(passwordChange.status, passwordChange.text).toBe(200)
    expect(passwordChange.body).toMatchObject({ status: 'ok' })
    const revokedSecondary = await requestJson(secondaryContext, '/api/bff/auth/me')
    expect(revokedSecondary.status, revokedSecondary.text).toBe(200)
    expect(revokedSecondary.body).toMatchObject({ authenticated: false })
    await loginWithPassword(context, password)
  })

  test('local Confirm Access renders idle and starts only from Continue', async () => {
    const sensitiveRequests: Array<'start' | 'password'> = []
    const captureSensitiveRequest = (request: { method(): string, url(): string }) => {
      if (request.method() !== 'POST') return

      const pathname = new URL(request.url()).pathname
      if (pathname === '/api/bff/auth/2fa/sensitive/start') {
        sensitiveRequests.push('start')
      }
      else if (pathname === '/api/bff/auth/2fa/sensitive/password') {
        sensitiveRequests.push('password')
      }
    }

    let releaseFirstStart!: () => void
    const firstStartGate = new Promise<void>((resolve) => {
      releaseFirstStart = resolve
    })
    let holdFirstStart = true

    await page.route('**/api/bff/auth/2fa/sensitive/start', async (route) => {
      if (route.request().method() === 'POST' && holdFirstStart) {
        holdFirstStart = false
        await firstStartGate
      }
      await route.continue()
    })
    page.on('request', captureSensitiveRequest)

    await page.goto('/profile/authentication', { waitUntil: 'networkidle' })
    await page.getByRole('button', { name: /^add$/i }).click()

    const dialog = page.getByRole('dialog')
    const passwordInput = dialog.locator('input[autocomplete="current-password"]')
    const continueButton = dialog.getByRole('button', { name: /^continue$/i })
    const loadingIcon = continueButton.locator('[data-slot="leadingIcon"].animate-spin')

    await expect(passwordInput).toBeVisible()
    await expect(continueButton).toBeVisible()
    await expect(continueButton).toBeDisabled()
    await expect(loadingIcon).toHaveCount(0)
    await page.waitForTimeout(250)
    expect(sensitiveRequests).toEqual([])

    await passwordInput.fill('DefinitelyWrong-123!')
    await expect(continueButton).toBeEnabled()
    await expect(loadingIcon).toHaveCount(0)
    expect(sensitiveRequests).toEqual([])

    const wrongPasswordResponse = page.waitForResponse(response =>
      new URL(response.url()).pathname === '/api/bff/auth/2fa/sensitive/password'
      && response.request().method() === 'POST',
    )
    await continueButton.click()
    await expect.poll(() => sensitiveRequests).toEqual(['start'])
    await expect(loadingIcon).toHaveCount(1)
    releaseFirstStart()

    const wrongPassword = await wrongPasswordResponse
    expect(wrongPassword.ok()).toBe(false)
    await expect.poll(() => sensitiveRequests).toEqual(['start', 'password'])
    await expect(dialog.getByRole('alert')).toBeVisible()
    await expect(loadingIcon).toHaveCount(0)

    await passwordInput.fill(password)
    await expect(continueButton).toBeEnabled()
    await expect(loadingIcon).toHaveCount(0)

    const correctPasswordResponse = page.waitForResponse(response =>
      new URL(response.url()).pathname === '/api/bff/auth/2fa/sensitive/password'
      && response.request().method() === 'POST',
    )
    const managementPage = page.waitForURL(/\/profile\/authentication\/two-factor/)
    await continueButton.click()

    const correctPassword = await correctPasswordResponse
    expect(correctPassword.ok()).toBe(true)
    await managementPage
    expect(sensitiveRequests).toEqual(['start', 'password', 'password'])

    const endAccess = await post('/api/bff/auth/2fa/sensitive/access/end', {})
    expect(endAccess.status, endAccess.text).toBe(200)

    page.off('request', captureSensitiveRequest)
    await page.unroute('**/api/bff/auth/2fa/sensitive/start')
  })

  test('TOTP enrollment, challenge, recovery-code use, and recovery-code replay denial', async () => {
    const enroll = await post('/api/bff/auth/2fa/enroll')
    expect(enroll.status, enroll.text).toBe(200)
    const uri = bodyString(enroll.body, 'uri')
    expect(uri).toBeTruthy()
    totpSecret = secretFromOtpUri(uri!)

    const confirm = await post('/api/bff/auth/2fa/confirm', { code: totp(totpSecret) })
    expect(confirm.status, confirm.text).toBe(200)
    expect(confirm.body).toHaveProperty('recovery_codes')
    const recoveryCodes = (confirm.body as { recovery_codes?: unknown }).recovery_codes
    expect(Array.isArray(recoveryCodes)).toBe(true)
    const recoveryCode = (recoveryCodes as string[])[0]
    expect(recoveryCode).toBeTruthy()

    const status = await requestJson(context, '/api/bff/security/2fa-status')
    expect(status.status, status.text).toBe(200)
    expect(status.body).toMatchObject({ enabled: true })
    await post('/api/bff/auth/logout', {})

    const recoveryLogin = await loginWithPassword(context, password)
    expect(recoveryLogin.body).toMatchObject({ requires2fa: true })
    const recoveryChallenge = await post('/api/bff/auth/2fa/challenge', { code: recoveryCode })
    expect(recoveryChallenge.status, recoveryChallenge.text).toBe(200)
    expect(recoveryChallenge.body).toMatchObject({ authenticated: true })
    await post('/api/bff/auth/logout', {})

    const replayLogin = await loginWithPassword(context, password)
    expect(replayLogin.body).toMatchObject({ requires2fa: true })
    const replay = await post('/api/bff/auth/2fa/challenge', { code: recoveryCode })
    expect(replay.status).toBeGreaterThanOrEqual(400)
    const totpChallenge = await post('/api/bff/auth/2fa/challenge', { code: totp(totpSecret) })
    expect(totpChallenge.status, totpChallenge.text).toBe(200)
    expect(totpChallenge.body).toMatchObject({ authenticated: true })
  })

  test('Confirm Access, recovery-code regeneration, and Two-Factor disable', async () => {
    const startAccess = await post('/api/bff/auth/2fa/sensitive/start', {
      action: 'accessTwoFactorManagement',
    })
    expect(startAccess.status, startAccess.text).toBe(200)
    expect(startAccess.body).toMatchObject({ step: 'password' })
    const accessPassword = await post('/api/bff/auth/2fa/sensitive/password', {
      password,
      purpose: 'access',
    })
    expect(accessPassword.status, accessPassword.text).toBe(200)
    expect(accessPassword.body).toMatchObject({ step: 'access' })
    const access = await requestJson(context, '/api/bff/auth/2fa/sensitive/access')
    expect(access.status, access.text).toBe(200)
    expect(access.body).toMatchObject({ status: 'ok' })

    const startRegenerate = await post('/api/bff/auth/2fa/sensitive/start', {
      action: 'regenerateRecoveryCodes',
    })
    expect(startRegenerate.status, startRegenerate.text).toBe(200)
    expect(startRegenerate.body).toMatchObject({ step: 'factor' })
    const regenerated = await post('/api/bff/auth/2fa/sensitive/finalize', {
      code: totp(totpSecret),
    })
    expect(regenerated.status, regenerated.text).toBe(200)
    const newRecoveryCodes = (regenerated.body as { recovery_codes?: unknown }).recovery_codes
    expect(Array.isArray(newRecoveryCodes)).toBe(true)
    regeneratedRecoveryCode = (newRecoveryCodes as string[])[0]
    expect(regeneratedRecoveryCode).toBeTruthy()

    const startDisable = await post('/api/bff/auth/2fa/sensitive/start', {
      action: 'disableTwoFactor',
    })
    expect(startDisable.status, startDisable.text).toBe(200)
    expect(startDisable.body).toMatchObject({ step: 'factor' })
    const disabled = await post('/api/bff/auth/2fa/sensitive/finalize', {
      code: totp(totpSecret),
    })
    expect(disabled.status, disabled.text).toBe(200)
    expect(disabled.body).toMatchObject({ action: 'disable_two_factor' })
    const afterDisable = await requestJson(context, '/api/bff/security/2fa-status')
    expect(afterDisable.body).toMatchObject({ enabled: false })
  })

  test('local OAuth browser binding, PKCE/nonce/signed-token callback, OAuth plus 2FA, and client-IP spoof boundary', async () => {
    await post('/api/bff/auth/logout', {})

    let providerAuthorizationUrl: string | undefined
    const captureProviderRequest = (request: { url(): string }) => {
      if (request.url().includes('/oauth/authorize')) providerAuthorizationUrl = request.url()
    }
    page.on('request', captureProviderRequest)
    await gotoHydratedAuthPage(page, '/login')
    await page.getByRole('button', { name: /google/i }).click()
    await page.waitForURL(/\/dashboard/, { timeout: 60_000 })

    expect(providerAuthorizationUrl).toBeTruthy()
    const authorizationUrl = new URL(providerAuthorizationUrl!)
    expect(authorizationUrl.searchParams.get('response_type')).toBe('code')
    expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe('S256')
    expect(authorizationUrl.searchParams.get('code_challenge')).toBeTruthy()
    expect(authorizationUrl.searchParams.get('nonce')).toBeTruthy()
    expect(authorizationUrl.searchParams.get('state')).toBeTruthy()
    const requestedScopes = authorizationUrl.searchParams.get('scope')?.split(/\s+/) ?? []
    expect(requestedScopes).toEqual(expect.arrayContaining(['openid', 'email', 'profile']))
    expect(authorizationUrl.searchParams.has('client_secret')).toBe(false)

    const oauthEnroll = await post('/api/bff/auth/2fa/enroll')
    expect(oauthEnroll.status, oauthEnroll.text).toBe(200)
    totpSecret = secretFromOtpUri(bodyString(oauthEnroll.body, 'uri')!)
    const oauthConfirm = await post('/api/bff/auth/2fa/confirm', { code: totp(totpSecret) })
    expect(oauthConfirm.status, oauthConfirm.text).toBe(200)
    await post('/api/bff/auth/logout', {})

    await gotoHydratedAuthPage(page, '/login')
    await page.getByRole('button', { name: /google/i }).click()
    await page.waitForURL(/\/2fa\/challenge/, { timeout: 60_000 })
    await fillTotpCodeOnPage(totp(totpSecret))
    await expect(page).toHaveURL(/\/dashboard/)
    page.off('request', captureProviderRequest)

    const missingProofCallback = await context.request.get(
      `${webOrigin()}/api/bff/auth/oauth/google/callback?code=not-a-code&state=not-a-state`,
      { maxRedirects: 0 },
    )
    expect(missingProofCallback.status()).toBe(302)
    expect(missingProofCallback.headers().location).toContain('/login?error=oauth')

    const spoofed = await requestJson(context, '/api/bff/auth/oauth/capabilities', {
      headers: {
        'x-forwarded-for': '198.51.100.7',
        'cf-connecting-ip': '198.51.100.7',
      },
    })
    expect(spoofed.status, spoofed.text).toBe(200)
    expect(spoofed.body).toMatchObject({ google_oauth_enabled: true })

    const spoofedOAuth = await context.request.get(`${webOrigin()}/api/bff/auth/oauth/google`, {
      headers: {
        'x-forwarded-for': '198.51.100.7, 203.0.113.8',
        'cf-connecting-ip': '198.51.100.7',
      },
      maxRedirects: 0,
    })
    expect(spoofedOAuth.status()).toBe(302)
    const spoofedLocation = spoofedOAuth.headers().location
    expect(spoofedLocation).toBeTruthy()
    const localProviderUrl = new URL(spoofedLocation!)
    expect(localProviderUrl.host).toBe(new URL(webOrigin()).host)
    expect(localProviderUrl.pathname).toBe('/api/bff/auth/oauth/local-provider/oauth/authorize')
  })
})
