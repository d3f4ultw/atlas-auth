import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.S06B_ORIGIN ?? 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const fixturesPath = resolve(repositoryRoot, '.git/s05b-b03-fixtures.json')
const secretPath = process.env.S06B_SECRET_FILE ?? resolve(repositoryRoot, '.git/s05a-test-key')
const operationId = '00000000-0000-4000-8000-000000000003'
const casesUserId = '00000000-0000-4000-8000-000000000002'
let browser
let fixtures
let secret

async function contextFor(label) {
  const actor = fixtures[label]
  assert.ok(actor, `The ${label} synthetic fixture must exist`)
  const token = await encode({ secret, token: { user: { id: actor.id, email: actor.email }, tokens: { accessToken: actor.access, refreshToken: actor.refresh } }, maxAge: 3600 })
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, reducedMotion: 'reduce' })
  await context.addCookies([{ name: 'next-auth.session-token', value: token, url: origin, httpOnly: true, sameSite: 'Lax' }])
  return context
}

async function openHarness(context, target) {
  const page = await context.newPage()
  page.setDefaultTimeout(10_000)
  const errors = []
  page.on('pageerror', error => errors.push(error.message.slice(0, 250)))
  const query = target ? `?targetId=${encodeURIComponent(target.id)}&email=${encodeURIComponent(target.email)}&role=user&status=active&verified=true` : ''
  const response = await page.goto(`${origin}/admin/s06b-action-modal-test${query}`, { waitUntil: 'domcontentloaded', timeout: 30_000 })
  assert.equal(response?.status(), 200)
  await page.getByTestId('s06b-open-modal').waitFor()
  await page.getByTestId('s06b-open-modal').waitFor({ state: 'visible' })
  await page.waitForFunction(() => !document.querySelector('[data-testid="s06b-open-modal"]')?.disabled, null, { timeout: 30_000 })
  return { page, errors }
}

function totp(secretHex, now = Date.now()) {
  const key = Buffer.from(secretHex, 'hex')
  assert.ok(key.length >= 10, 'fixture TOTP material should be valid hexadecimal')
  const message = Buffer.alloc(8)
  message.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)))
  const digest = createHmac('sha1', key).update(message).digest()
  const offset = digest[digest.length - 1] & 0x0f
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

async function fillCredentials(page, actor) {
  const code = totp(actor.totpSecret)
  await page.getByTestId('admin-confirm-access-password').fill(actor.password)
  await page.getByTestId('admin-confirm-access-totp').fill(code)
  return { password: actor.password, code }
}

async function waitForModalClosed(page) {
  await page.waitForFunction(() => {
    const summary = document.querySelector('[data-testid="admin-confirm-access-summary"]')
    return !summary || summary.closest('[role="dialog"]')?.getAttribute('data-state') === 'closed'
  })
}

function referenceRoute(page, onPrepare) {
  return page.route('**/api/bff/admin/operation-references', async route => {
    await onPrepare()
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ operation_id: operationId, expires_at: '2026-12-17T12:05:00Z', tag: 'a'.repeat(64) }) })
  })
}

before(async () => {
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/)
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length >= 48)
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => browser?.close())

test('test-only Confirm Access modal preserves cancellation and pending-operation guarantees', { timeout: 120_000 }, async t => {
  await t.test('dialog opens in English and Spanish, focuses credentials, and clears fields on close and reopen', async t => {
    const context = await contextFor('owner')
    t.after(() => context.close())
    const { page, errors } = await openHarness(context)
    t.after(() => page.close())
    await page.getByTestId('s06b-open-modal').click()
    const dialog = page.getByRole('dialog').filter({ has: page.getByTestId('admin-confirm-access-summary') })
    const password = page.getByTestId('admin-confirm-access-password')
    const totp = page.getByTestId('admin-confirm-access-totp')
    await dialog.waitFor()
    await assert.equal(await password.evaluate(element => element === document.activeElement), true)
    await password.fill('synthetic-password')
    await totp.fill('123456')
    await page.getByTestId('admin-confirm-access-cancel').click()
    await waitForModalClosed(page)
    await page.waitForFunction(() => document.querySelector('[data-testid="s06b-open-modal"]') === document.activeElement)
    await page.getByTestId('s06b-open-modal').click()
    assert.equal(await password.inputValue(), '')
    assert.equal(await totp.inputValue(), '')
    assert.match(await dialog.getByRole('heading').first().innerText(), /Confirm administrative action/i)
    await page.getByTestId('admin-confirm-access-cancel').click()
    await page.getByTestId('s06b-toggle-locale').click()
    await page.setViewportSize({ width: 390, height: 844 })
    await page.getByTestId('s06b-open-modal').click()
    assert.equal(await dialog.getByRole('heading').first().innerText(), 'Confirma la acción administrativa')
    const bounds = await dialog.boundingBox()
    assert.ok(bounds && bounds.x >= 0 && bounds.y >= 0 && bounds.x + bounds.width <= 390 && bounds.y + bounds.height <= 844,
      'the translated dialog should remain within a 390 × 844 viewport')
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true,
      'the translated dialog should not cause horizontal viewport overflow')
    assert.equal(await password.isVisible(), true)
    assert.equal(await totp.isVisible(), true)
    assert.equal(await page.getByTestId('admin-confirm-access-submit').isVisible(), true)
    await page.keyboard.press('Escape')
    await waitForModalClosed(page)
    await page.waitForFunction(() => document.querySelector('[data-testid="s06b-open-modal"]') === document.activeElement)
    assertClean(errors)
  })

  await t.test('Enter and click submit only prepare once while preparation is held', async t => {
    const context = await contextFor('owner')
    t.after(() => context.close())
    const { page, errors } = await openHarness(context)
    t.after(() => page.close())
    let release
    const held = new Promise(resolveHeld => { release = resolveHeld })
    let prepares = 0
    await referenceRoute(page, async () => { prepares++; await held })
    let effects = 0
    await page.route(`**/api/bff/admin/users/${casesUserId}/suspend`, async route => {
      if (route.request().method() !== 'POST') return route.continue()
      effects++
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ operation_id: operationId, outcome: 'committed' }) })
    })
    await page.getByTestId('s06b-open-modal').click()
    await page.getByTestId('admin-confirm-access-password').fill('synthetic-password')
    await page.getByTestId('admin-confirm-access-totp').fill('123456')
    const prepareRequest = page.waitForRequest('**/api/bff/admin/operation-references')
    await page.getByTestId('admin-confirm-access-totp').press('Enter')
    await prepareRequest
    assert.equal(prepares, 1)
    assert.equal(await page.getByTestId('admin-confirm-access-submit').isDisabled(), true)
    await page.locator('#admin-confirm-access-form').dispatchEvent('submit', { bubbles: true, cancelable: true })
    release()
    await page.waitForFunction(id => document.querySelector('[data-testid="s06b-result"]')?.textContent === `${id}:committed`, operationId)
    assert.equal(effects, 1)
    assertClean(errors)
  })

  await t.test('Escape during held preparation sends no effect', async t => {
    const context = await contextFor('owner')
    t.after(() => context.close())
    const { page, errors } = await openHarness(context)
    t.after(() => page.close())
    let release
    const held = new Promise(resolveHeld => { release = resolveHeld })
    let prepares = 0
    let effects = 0
    await referenceRoute(page, async () => { prepares++; await held })
    await page.route(`**/api/bff/admin/users/${casesUserId}/suspend`, async route => {
      if (route.request().method() !== 'POST') return route.continue()
      effects++
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ operation_id: operationId, outcome: 'committed' }) })
    })
    await page.getByTestId('s06b-open-modal').click()
    await page.getByTestId('admin-confirm-access-password').fill('synthetic-password')
    await page.getByTestId('admin-confirm-access-totp').fill('123456')
    const request = page.waitForRequest('**/api/bff/admin/operation-references')
    await page.getByTestId('admin-confirm-access-submit').click()
    await request
    await page.keyboard.press('Escape')
    release()
    await page.waitForTimeout(100)
    assert.equal(prepares, 1)
    assert.equal(effects, 0)
    assertClean(errors)
  })

  await t.test('dismissal after dispatch leaves original operation ID pending and does not replay', async t => {
    const context = await contextFor('owner')
    t.after(() => context.close())
    const { page, errors } = await openHarness(context)
    t.after(() => page.close())
    await referenceRoute(page, async () => {})
    let effectRelease
    const effectHeld = new Promise(resolveHeld => { effectRelease = resolveHeld })
    let effects = 0
    await page.route(`**/api/bff/admin/users/${casesUserId}/suspend`, async route => {
      if (route.request().method() !== 'POST') return route.continue()
      effects++
      await effectHeld
      await route.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ statusCode: 503, statusMessage: 'ADMIN_OUTCOME_UNKNOWN' }) }).catch(() => {})
    })
    await page.getByTestId('s06b-open-modal').click()
    await page.getByTestId('admin-confirm-access-password').fill('synthetic-password')
    await page.getByTestId('admin-confirm-access-totp').fill('123456')
    const effectRequest = page.waitForRequest(request => request.url().includes('/api/bff/admin/users/') && request.method() === 'POST')
    await page.getByTestId('admin-confirm-access-submit').click()
    await effectRequest
    await page.getByTestId('admin-confirm-access-cancel').click()
    const stored = await page.evaluate(() => Object.values(sessionStorage).join('|'))
    assert.ok(stored.includes(operationId), 'the original operation ID should remain available for recovery')
    assert.equal(effects, 1)
    assert.doesNotMatch(await page.locator('body').innerText(), /rolled back|reversed/i)
    effectRelease()
    await page.waitForTimeout(100)
    assert.equal(effects, 1)
    assertClean(errors)
  })

  await t.test('real BFF preparation and valid local factors confirm the dedicated synthetic target', async t => {
    const actor = fixtures.owner
    const target = fixtures.b01Target
    assert.ok(actor?.password && actor?.totpSecret && target?.id && target?.email)
    const context = await contextFor('owner')
    t.after(() => context.close())
    const { page, errors } = await openHarness(context, target)
    t.after(() => page.close())
    await page.getByTestId('s06b-open-modal').click()
    const factors = await fillCredentials(page, actor)
    const prepareResponsePromise = page.waitForResponse(response => response.url().includes('/api/bff/admin/operation-references') && response.request().method() === 'POST')
    const effectResponsePromise = page.waitForResponse(response => response.url().includes(`/api/bff/admin/users/${target.id}/suspend`) && response.request().method() === 'POST')
    await page.getByTestId('admin-confirm-access-submit').click()
    const prepared = await (await prepareResponsePromise).json()
    const actualOperationId = prepared.operation_id
    const effectResponse = await effectResponsePromise
    const effectBody = await effectResponse.json()
    assert.match(actualOperationId, /^[0-9a-f-]{36}$/)
    assert.equal(effectResponse.status(), 200)
    assert.equal(Object.hasOwn(effectBody, 'proof'), false)
    assert.equal(JSON.stringify(effectBody).includes('proof_secret'), false)
    await page.getByTestId('admin-confirm-access-status').waitFor()
    await page.waitForFunction(id => {
      const result = document.querySelector('[data-testid="s06b-result"]')?.textContent ?? ''
      return new RegExp(`^${id}:(committed|unknown)$`).test(result)
    }, actualOperationId, { timeout: 30_000 })
    const result = await page.getByTestId('s06b-result').innerText()
    assert.match(result, new RegExp(`^${actualOperationId}:(committed|unknown)$`))
    assert.equal(result.startsWith(`${actualOperationId}:committed`), true, 'real confirmation against valid fixture factors should commit')
    const sensitiveSurfaces = await page.evaluate(() => ({
      url: location.href,
      text: document.body.innerText,
      local: Object.values(localStorage).join('|'),
      session: Object.values(sessionStorage).join('|'),
    }))
    const noCredentialLeak = ![sensitiveSurfaces.url, sensitiveSurfaces.text, sensitiveSurfaces.local, sensitiveSurfaces.session]
      .some(value => value.includes(factors.password) || value.includes(factors.code) || value.includes(prepared.tag))
    assert.equal(noCredentialLeak, true, 'confirmation factors must not persist in browser-visible surfaces')
    const detail = await context.request.get(`${origin}/api/bff/admin/users/${target.id}`)
    assert.equal(detail.status(), 200)
    const changedTarget = await detail.json()
    assert.equal(changedTarget.status, 'suspended', 'the real database-backed detail should reflect the confirmed effect')
    assertClean(errors)
  })
})

function assertClean(errors) {
  assert.deepEqual(errors, [], 'the browser should not throw during the modal flow')
}
