import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { chmodSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import { Pool } from 'pg'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.S06B_B03_ORIGIN ?? 'http://127.0.0.1:38761'
const fixturePath = process.env.S06B_B03_FIXTURE_FILE
const secretPath = process.env.S06B_B03_SECRET_FILE ?? process.env.NUXT_SECRET_FILE
const readbackUrl = process.env.S06B_B03_READBACK_DATABASE_URL
const setupUrl = process.env.S06B_B03_SETUP_DATABASE_URL
const screenshotRoot = process.env.S06B_B03_SCREENSHOT_DIR
  ? resolve(process.env.S06B_B03_SCREENSHOT_DIR)
  : null
const cookieName = 'next-auth.session-token'
const english = JSON.parse(readFileSync(resolve(process.cwd(), 'i18n/locales/en.json'), 'utf8'))

let fixtures
let secret
let browser
let readback
let setup

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(value && typeof value === 'object', `The ${label} isolated fixture should exist`)
  for (const key of ['id', 'session', 'access', 'refresh', 'email']) {
    assert.equal(typeof value[key], 'string', `The ${label} fixture should include ${key}`)
    assert.ok(value[key].length > 0, `The ${label} fixture should include a nonempty ${key}`)
  }
  return value
}

function roleTarget(label) {
  const value = fixture(label)
  for (const key of ['assigned_role', 'status', 'email_verified']) {
    assert.ok(Object.hasOwn(value, key), `The ${label} fixture should include ${key}`)
  }
  assert.equal(typeof value.email_verified, 'boolean')
  return value
}

function totp(secretHex, now = Date.now()) {
  const key = Buffer.from(secretHex, 'hex')
  assert.ok(key.length >= 10, 'The isolated TOTP key should contain valid hex bytes')
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30_000)))
  const digest = createHmac('sha1', key).update(counter).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = digest.readUInt32BE(offset) & 0x7fffffff
  return String(binary % 1_000_000).padStart(6, '0')
}

function expectedTarget(target) {
  return {
    assigned_role: target.assigned_role,
    status: target.status,
    email_verified: target.email_verified,
    email: target.email,
  }
}

function roleIntent(target, newRole) {
  return {
    action: 'change_role',
    target_user_id: target.id,
    expected_target: expectedTarget(target),
    parameters: { previous_role: target.assigned_role, new_role: newRole },
  }
}

function sanitize(value, secrets) {
  let result = value
  for (const secretValue of secrets) {
    if (secretValue) result = result.replaceAll(secretValue, '[redacted]')
  }
  return result.slice(0, 300)
}

function attachDiagnostics(page, secrets = []) {
  const diagnostics = { pageErrors: [], hydrationWarnings: [], requests: [], responses: [], secrets }
  page.on('pageerror', error => diagnostics.pageErrors.push(sanitize(error.message, secrets)))
  page.on('console', message => {
    if (['error', 'warning'].includes(message.type())
      && /hydration|hydrated|server rendered/i.test(message.text())) {
      diagnostics.hydrationWarnings.push(sanitize(message.text(), secrets))
    }
  })
  page.on('request', request => {
    const url = new URL(request.url())
    if (url.pathname.startsWith('/api/bff/admin/')) {
      diagnostics.requests.push({ method: request.method(), path: url.pathname })
    }
  })
  page.on('response', response => {
    const url = new URL(response.url())
    if (url.pathname.startsWith('/api/bff/admin/')) {
      diagnostics.responses.push({ method: response.request().method(), path: url.pathname, status: response.status() })
    }
  })
  return diagnostics
}

function assertClean(diagnostics, label) {
  assert.deepEqual(diagnostics.pageErrors, [], `${label} should not throw in the browser`)
  assert.deepEqual(diagnostics.hydrationWarnings, [], `${label} should not emit hydration warnings`)
}

async function makeContext(label) {
  const actor = fixture(label)
  const token = await encode({
    secret,
    token: {
      user: { id: actor.id, email: actor.email },
      tokens: { accessToken: actor.access, refreshToken: actor.refresh },
    },
    maxAge: 3600,
  })
  const context = await browser.newContext({
    viewport: { width: 1440, height: 960 },
    reducedMotion: 'reduce',
  })
  await context.addCookies([{
    name: cookieName,
    value: token,
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

async function openDetail(context, targetId, diagnosticsSecrets = []) {
  const page = await context.newPage()
  page.setDefaultTimeout(12_000)
  const diagnostics = attachDiagnostics(page, diagnosticsSecrets)
  const response = await page.goto(`${origin}/admin/users/${targetId}`, {
    waitUntil: 'domcontentloaded',
    timeout: 30_000,
  })
  if (response?.status() === 200 || response?.status() === 404) {
    await page.waitForFunction(() => {
      const button = document.querySelector('[data-testid="admin-user-detail-refresh"]')
      return button instanceof HTMLButtonElement && !button.disabled
    }, null, { timeout: 30_000 })
  }
  return { page, response, diagnostics }
}

async function optionsFor(page) {
  return page.getByTestId('admin-user-role-select').locator('option').evaluateAll(options =>
    options.map(option => option.value).filter(value => value !== ''),
  )
}

async function captureMaskedScreenshot(page, fileName, emails) {
  if (!screenshotRoot) return
  mkdirSync(screenshotRoot, { recursive: true, mode: 0o700 })
  chmodSync(screenshotRoot, 0o700)
  const path = resolve(screenshotRoot, fileName)
  const masks = [...new Set(emails)].map(email => page.getByText(email, { exact: true }))
  await page.screenshot({
    path,
    fullPage: false,
    animations: 'disabled',
    mask: masks,
    maskColor: '#ffffff',
  })
  assert.equal(statSync(path).isFile(), true, 'The sanitized visual evidence should be written')
}

async function fillConfirmation(page, actor, diagnostics) {
  const code = totp(actor.totpSecret)
  diagnostics.secrets.push(actor.password, code)
  await page.getByTestId('admin-confirm-access-password').fill(actor.password)
  await page.getByTestId('admin-confirm-access-totp').fill(code)
  return { password: actor.password, code }
}

function responsePath(response) {
  return new URL(response.url()).pathname
}

async function submitRoleChange(page, actor, target, newRole, diagnostics, options = {}) {
  const select = page.getByTestId('admin-user-role-select')
  const openButton = page.getByTestId('admin-user-role-change')
  await select.selectOption(newRole)
  await openButton.click()
  const summary = page.getByTestId('admin-confirm-access-summary')
  await summary.waitFor()
  const summaryText = await summary.innerText()
  assert.ok(summaryText.includes(english.admin.users.roles[target.assigned_role]), 'The confirmation should show the current role')
  assert.ok(summaryText.includes(english.admin.users.roles[newRole]), 'The confirmation should show the selected role')

  if (options.captureReview) {
    await captureMaskedScreenshot(page, options.captureReview, [actor.email, target.email])
  }

  const factors = await fillConfirmation(page, actor, diagnostics)
  const prepareResponsePromise = page.waitForResponse(response =>
    responsePath(response) === '/api/bff/admin/operation-references'
      && new URL(response.url()).search === '?version=2'
      && response.request().method() === 'POST',
  )
  const effectResponsePromise = page.waitForResponse(response =>
    responsePath(response) === `/api/bff/admin/users/${target.id}/role`
      && new URL(response.url()).search === '?version=2'
      && response.request().method() === 'PATCH',
  )
  await page.getByTestId('admin-confirm-access-submit').click()
  const prepareResponse = await prepareResponsePromise
  assert.equal(prepareResponse.status(), 200, 'The real Rust/PostgreSQL registration should succeed')
  const reference = await prepareResponse.json()
  assert.match(reference.operation_id, /^[0-9a-f-]{36}$/i, 'The browser should receive the registered operation ID')

  const effectResponse = await effectResponsePromise
  const effectBody = effectResponse.request().postDataJSON()
  assert.equal(effectBody.previous_role, target.assigned_role)
  assert.equal(effectBody.new_role, newRole)
  assert.deepEqual(effectBody.expected_target, expectedTarget(target))
  assert.equal(Object.hasOwn(effectBody, 'proof'), false, 'The browser request should not carry the server-issued proof')
  assert.equal(effectBody.confirmation.password, factors.password)
  assert.equal(effectBody.confirmation.totp_code, factors.code)
  assert.equal(effectResponse.status(), 200, 'The authorized role effect should commit')
  const result = await effectResponse.json()
  assert.equal(result.operation_id, reference.operation_id)
  assert.equal(result.outcome, 'committed')

  const surfaces = await page.evaluate(() => ({
    url: location.href,
    text: document.body.innerText,
    local: Object.values(localStorage).join('|'),
    session: Object.values(sessionStorage).join('|'),
  }))
  for (const value of Object.values(surfaces)) {
    assert.equal(value.includes(factors.password), false, 'The password should not persist in browser-visible surfaces')
    assert.equal(value.includes(factors.code), false, 'The TOTP code should not persist in browser-visible surfaces')
  }
  assertClean(diagnostics, 'The Owner role-change flow')
  return { operationId: reference.operation_id, effectResponse }
}

async function readRoleEvidence(targetId, operationId) {
  const result = await readback.query(
    `SELECT
       (SELECT role FROM public.users WHERE id = $1) AS role,
       (SELECT status FROM public.administrative_operation_lifecycle
        WHERE operation_id = $2 AND target_user_id = $1) AS lifecycle_status,
       (SELECT COUNT(*)::integer FROM public.administrative_audit_events
        WHERE target_user_id = $1 AND correlation_id = $2
          AND action = 'role_changed' AND outcome = 'success') AS audit_count,
       (SELECT COUNT(*)::integer FROM public.administrative_action_proofs
        WHERE id = $2 AND consumed_at IS NOT NULL) AS consumed_proof_count`,
    [targetId, operationId],
  )
  assert.equal(result.rowCount, 1)
  return result.rows[0]
}

async function readLifecycle(actorId, targetId) {
  const result = await readback.query(
    `SELECT COUNT(*)::integer AS count
       FROM public.administrative_operation_lifecycle
      WHERE actor_user_id = $1 AND target_user_id = $2 AND action = 'change_role'`,
    [actorId, targetId],
  )
  return result.rows[0].count
}

async function prepareRequest(context, target, newRole) {
  return context.request.post(`${origin}/api/bff/admin/operation-references?version=2`, {
    data: roleIntent(target, newRole),
    headers: { origin },
    timeout: 20_000,
  })
}

before(async () => {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/, 'Use the isolated loopback Web runtime')
  assert.ok(fixturePath, 'S06B_B03_FIXTURE_FILE should point to the isolated actor fixture')
  assert.ok(secretPath, 'S06B_B03_SECRET_FILE or NUXT_SECRET_FILE should point to the Auth.js key file')
  assert.ok(readbackUrl, 'S06B_B03_READBACK_DATABASE_URL should use the isolated read-only role')
  assert.ok(setupUrl, 'S06B_B03_SETUP_DATABASE_URL should use the isolated fixture owner role')
  fixtures = JSON.parse(readFileSync(fixturePath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48, 'The Auth.js test secret should be ephemeral and sufficiently long')
  for (const label of [
    'owner', 'admin', 'support', 'user',
    'b03RoleUser', 'b03RoleSupport', 'b03RoleAdmin', 'b03Conflict', 'b03Pending',
  ]) fixture(label)
  for (const label of ['owner', 'admin', 'support', 'user', 'b03RoleUser', 'b03RoleSupport', 'b03RoleAdmin', 'b03Conflict', 'b03Pending']) {
    const actor = fixture(label)
    assert.equal(typeof actor.password, 'string', `The ${label} fixture should include a local password`)
    assert.equal(typeof actor.totpSecret, 'string', `The ${label} fixture should include a TOTP seed`)
  }
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
  readback = new Pool({ connectionString: readbackUrl, max: 2, statement_timeout: 10_000 })
  setup = new Pool({ connectionString: setupUrl, max: 1, statement_timeout: 10_000 })
  const identity = await readback.query(
    `SELECT current_database() AS database_name, current_user AS role_name,
            inet_server_port() AS port, current_setting('server_version_num')::integer AS version`,
  )
  assert.deepEqual(identity.rows[0], {
    database_name: 'aa_b03_api',
    role_name: 'aa_b03_read',
    port: 38763,
    version: 190000,
  }, 'The evidence connection should be the isolated PostgreSQL 19 read-only identity')
  const setupIdentity = await setup.query('SELECT session_user, current_user')
  assert.equal(setupIdentity.rows[0].current_user, 'atlas_auth_owner', 'The fixture writer should be scoped to the schema owner role')
})

after(async () => {
  await setup?.end()
  await readback?.end()
  await browser?.close()
})

test('S06b B03 Owner role administration uses exact intent and authoritative receipts', { timeout: 240_000 }, async t => {
  await t.test('Owner choices exclude the current and Owner roles, Escape restores focus, and promotion/demotion commit once', async t => {
    const owner = fixture('owner')
    const targetUser = roleTarget('b03RoleUser')
    const targetSupport = roleTarget('b03RoleSupport')
    const targetAdmin = roleTarget('b03RoleAdmin')
    assert.equal(targetUser.assigned_role, 'user')
    assert.equal(targetSupport.assigned_role, 'support')
    assert.equal(targetAdmin.assigned_role, 'admin')
    const context = await makeContext('owner')
    t.after(() => context.close())
    const { page, response, diagnostics } = await openDetail(context, targetUser.id, [owner.password])
    t.after(() => page.close())
    assert.equal(response?.status(), 200)
    await page.getByTestId('admin-user-detail-page').waitFor()
    assert.equal(await page.getByTestId('admin-user-detail-role').innerText(), english.admin.users.roles.user)
    assert.deepEqual(new Set(await optionsFor(page)), new Set(['support', 'admin']))
    assert.equal(await page.getByTestId('admin-user-role-change').isDisabled(), true)

    await page.getByTestId('admin-user-role-select').selectOption('admin')
    await page.getByTestId('admin-user-role-change').click()
    await page.getByTestId('admin-confirm-access-summary').waitFor()
    await page.keyboard.press('Escape')
    await page.waitForFunction(() => document.activeElement?.getAttribute('data-testid') === 'admin-user-role-change')
    assert.equal(await page.getByTestId('admin-user-role-select').inputValue(), 'admin',
      'A harmless role choice may remain after ordinary cancellation so focus can return to its opener')
    assert.equal(await page.getByTestId('admin-user-detail-role').innerText(), english.admin.users.roles.user)
    assertClean(diagnostics, 'Escape cancellation')

    await page.getByTestId('admin-user-role-change').click()
    await page.getByTestId('admin-confirm-access-summary').waitFor()
    await captureMaskedScreenshot(page, 'b03-owner-role-review-en-light-1440.png', [owner.email, targetUser.email])
    await page.getByTestId('admin-confirm-access-cancel').click()
    await page.waitForFunction(() => document.activeElement?.getAttribute('data-testid') === 'admin-user-role-change')

    const promotion = await submitRoleChange(page, owner, targetUser, 'admin', diagnostics)
    await page.getByTestId('admin-user-detail-role').getByText(english.admin.users.roles.admin).waitFor()
    const promotionEvidence = await readRoleEvidence(targetUser.id, promotion.operationId)
    assert.equal(promotionEvidence.role, 'admin')
    assert.equal(promotionEvidence.lifecycle_status, 'committed')
    assert.equal(promotionEvidence.audit_count, 1)
    assert.equal(promotionEvidence.consumed_proof_count, 1)

    await page.goto(`${origin}/admin/users/${targetSupport.id}`, { waitUntil: 'domcontentloaded' })
    await page.getByTestId('admin-user-detail-page').waitFor()
    assert.deepEqual(new Set(await optionsFor(page)), new Set(['user', 'admin']))

    await page.goto(`${origin}/admin/users/${targetAdmin.id}`, { waitUntil: 'domcontentloaded' })
    await page.getByTestId('admin-user-detail-page').waitFor()
    assert.deepEqual(new Set(await optionsFor(page)), new Set(['user', 'support']))
    assert.equal((await page.getByTestId('admin-user-role-select').locator('option').allTextContents())
      .some(value => value.toLowerCase().includes('owner')), false,
    'The UI should never offer Owner as an assigned role')

    const demotion = await submitRoleChange(page, owner, targetAdmin, 'user', diagnostics)
    await page.getByTestId('admin-user-detail-role').getByText(english.admin.users.roles.user).waitFor()
    const demotionEvidence = await readRoleEvidence(targetAdmin.id, demotion.operationId)
    assert.equal(demotionEvidence.role, 'user')
    assert.equal(demotionEvidence.lifecycle_status, 'committed')
    assert.equal(demotionEvidence.audit_count, 1)
    assert.equal(demotionEvidence.consumed_proof_count, 1)
    assertClean(diagnostics, 'Owner promotion and demotion')
  })

  await t.test('Admin, Support, ordinary users, self and invalid role requests cannot change roles', async t => {
    const target = roleTarget('b03RoleSupport')
    for (const label of ['admin', 'support']) {
      const actor = fixture(label)
      const context = await makeContext(label)
      t.after(() => context.close())
      const before = await readLifecycle(actor.id, target.id)
      const response = await prepareRequest(context, target, 'admin')
      assert.equal(response.status(), 403, `${label} should receive an authoritative Owner-only denial`)
      assert.equal(await readLifecycle(actor.id, target.id), before, `${label} should not register a role operation`)
      const { page, diagnostics } = await openDetail(context, target.id, [actor.password])
      t.after(() => page.close())
      assert.equal(await page.getByTestId('admin-user-role-select').count(), 0)
      assert.equal(await page.getByTestId('admin-user-role-change').count(), 0)
      assertClean(diagnostics, `${label} denied role page`)
    }

    const ordinary = fixture('user')
    const ordinaryContext = await makeContext('user')
    t.after(() => ordinaryContext.close())
    const ordinaryPage = await ordinaryContext.newPage()
    const ordinaryDiagnostics = attachDiagnostics(ordinaryPage, [ordinary.password])
    await ordinaryPage.goto(`${origin}/admin/users/${target.id}`, { waitUntil: 'domcontentloaded' })
    t.after(() => ordinaryPage.close())
    assert.equal(await ordinaryPage.getByTestId('admin-user-role-select').count(), 0)
    assert.equal(await ordinaryPage.getByTestId('admin-user-role-change').count(), 0)
    assertClean(ordinaryDiagnostics, 'Ordinary-user denied role page')

    const owner = fixture('owner')
    const ownerContext = await makeContext('owner')
    t.after(() => ownerContext.close())
    const self = await prepareRequest(ownerContext, owner, 'admin')
    assert.ok(self.status() >= 400 && self.status() < 500, 'Owner self-target role preparation should be rejected')
    assert.equal(await readLifecycle(owner.id, owner.id), 0, 'Owner self-target denial should not register an operation')

    const { page: ownerPage, response: ownerResponse } = await openDetail(ownerContext, owner.id, [owner.password])
    t.after(() => ownerPage.close())
    assert.equal(ownerResponse?.status(), 404, 'The Owner target should remain outside administrative detail scope')
    assert.equal(await ownerPage.getByTestId('admin-user-role-select').count(), 0)
    assert.equal(await ownerPage.getByTestId('admin-user-role-change').count(), 0)

    const noOp = await prepareRequest(ownerContext, target, 'support')
    assert.equal(noOp.status(), 400, 'A no-op role request should be rejected by the strict BFF contract')
    const ownerAssignment = await ownerContext.request.post(`${origin}/api/bff/admin/operation-references?version=2`, {
      data: { ...roleIntent(target, 'admin'), parameters: { previous_role: 'support', new_role: 'owner' } },
      headers: { origin },
      timeout: 20_000,
    })
    assert.equal(ownerAssignment.status(), 400, 'Owner must not be an assignable ordinary role')
  })

  await t.test('A changed target returns conflict, refreshes the detail, and discards the reviewed intent', async t => {
    const owner = fixture('owner')
    const target = roleTarget('b03Conflict')
    const context = await makeContext('owner')
    t.after(() => context.close())
    const { page, diagnostics } = await openDetail(context, target.id, [owner.password])
    t.after(() => page.close())
    assert.equal(await page.getByTestId('admin-user-detail-role').innerText(), english.admin.users.roles.user)

    let operationId
    await page.route(url => url.pathname === '/api/bff/admin/operation-references'
      && url.search === '?version=2', async route => {
      const response = await route.fetch()
      assert.equal(response.status(), 200, 'The Rust reservation should succeed before the target changes')
      const reference = await response.json()
      operationId = reference.operation_id
      assert.match(operationId, /^[0-9a-f-]{36}$/i)
      const changed = await setup.query(
        `UPDATE public.users SET role = 'support' WHERE id = $1 AND role = 'user'`,
        [target.id],
      )
      assert.equal(changed.rowCount, 1, 'The isolated fixture should change the target after reservation')
      await route.fulfill({ response })
    })

    await page.getByTestId('admin-user-role-select').selectOption('admin')
    await page.getByTestId('admin-user-role-change').click()
    await page.getByTestId('admin-confirm-access-summary').waitFor()
    await fillConfirmation(page, owner, diagnostics)
    const effectResponsePromise = page.waitForResponse(response =>
      responsePath(response) === `/api/bff/admin/users/${target.id}/role`
        && new URL(response.url()).search === '?version=2'
        && response.request().method() === 'PATCH',
    )
    await page.getByTestId('admin-confirm-access-submit').click()
    const effectResponse = await effectResponsePromise
    assert.equal(effectResponse.status(), 409, 'Rust should reject a stale expected target')
    assert.ok(operationId, 'The prepared ID should be available for conflict evidence')
    await page.getByTestId('admin-user-role-review-notice').waitFor()
    await page.getByTestId('admin-confirm-access-summary').waitFor({ state: 'detached' })
    await page.getByTestId('admin-user-detail-role').getByText(english.admin.users.roles.support).waitFor()
    assert.equal(await page.getByTestId('admin-user-role-select').inputValue(), '',
      'The conflict should discard the old selected role and require a new review')
    const evidence = await readRoleEvidence(target.id, operationId)
    assert.equal(evidence.role, 'support')
    assert.notEqual(evidence.lifecycle_status, 'committed')
    assert.equal(evidence.audit_count, 0)
    assert.equal(evidence.consumed_proof_count, 0)
    assertClean(diagnostics, 'Changed-target conflict recovery')
  })

  await t.test('An interrupted effect request remains pending through reload without replay', async t => {
    const owner = fixture('owner')
    const target = roleTarget('b03Pending')
    const context = await makeContext('owner')
    t.after(() => context.close())
    const { page, diagnostics } = await openDetail(context, target.id, [owner.password])
    t.after(() => page.close())
    let operationId
    let effectRequests = 0
    await page.route(url => url.pathname === `/api/bff/admin/users/${target.id}/role`
      && url.search === '?version=2', async route => {
      effectRequests++
      await route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ statusCode: 503, statusMessage: 'ADMIN_OUTCOME_UNKNOWN' }),
      })
    })

    await page.getByTestId('admin-user-role-select').selectOption('support')
    await page.getByTestId('admin-user-role-change').click()
    await page.getByTestId('admin-confirm-access-summary').waitFor()
    await fillConfirmation(page, owner, diagnostics)
    const prepareResponsePromise = page.waitForResponse(response =>
      responsePath(response) === '/api/bff/admin/operation-references'
        && new URL(response.url()).search === '?version=2'
        && response.request().method() === 'POST',
    )
    await page.getByTestId('admin-confirm-access-submit').click()
    const prepareResponse = await prepareResponsePromise
    assert.equal(prepareResponse.status(), 200)
    operationId = (await prepareResponse.json()).operation_id
    assert.match(operationId, /^[0-9a-f-]{36}$/i)
    await page.waitForFunction(id => Object.values(sessionStorage).some(value => value.includes(id)), operationId)
    assert.equal(effectRequests, 1, 'The browser should dispatch the original role request once')

    const statusResponse = await context.request.get(`${origin}/api/bff/admin/operations/${operationId}?version=2`, {
      timeout: 20_000,
    })
    assert.equal(statusResponse.status(), 200, 'The owned lifecycle read should remain available')
    const statusPayload = await statusResponse.json()
    const status = statusPayload.data ?? statusPayload
    assert.equal(status.operation_id, operationId)
    assert.equal(status.outcome, 'pending', 'The registered operation should remain pending when dispatch never reaches Rust')

    await page.reload({ waitUntil: 'domcontentloaded' })
    await page.getByTestId('admin-user-detail-page').waitFor()
    await page.locator(`[data-operation-id="${operationId}"]`).waitFor({ timeout: 30_000 })
    await page.waitForFunction(({ id, expected }) => {
      const row = document.querySelector(`[data-operation-id="${id}"]`)
      return row?.innerText.includes(expected) === true
    }, { id: operationId, expected: english.admin.operationStatus.outcomes.pending }, { timeout: 30_000 })
    assert.equal(effectRequests, 1, 'Reload and owned recovery should not replay the role effect')
    const evidence = await readRoleEvidence(target.id, operationId)
    assert.equal(evidence.role, 'user')
    assert.equal(evidence.lifecycle_status, 'prepared')
    assert.equal(evidence.audit_count, 0)
    assert.equal(evidence.consumed_proof_count, 0)
    assertClean(diagnostics, 'Pending role recovery')
  })
})
