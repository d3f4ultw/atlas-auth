import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium } from '@playwright/test'
import nextAuthJwt from 'next-auth/jwt'

const { encode } = nextAuthJwt

function totp(secret) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const digest = createHmac('sha1', Buffer.from(secret, 'hex')).update(counter).digest()
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

function readOperation(operationId) {
  const executable = process.env.S06B_OPERATION_FIXTURE
  assert.ok(executable, 'task-owned operation fixture readback helper is required')
  const result = spawnSync(executable, ['read', operationId], { encoding: 'utf8', maxBuffer: 64 * 1024 })
  assert.equal(result.error, undefined, 'operation fixture helper should start')
  assert.equal(result.status, 0, 'operation fixture helper should read back durable state')
  return JSON.parse(result.stdout.trim())
}

async function waitFor(label, predicate, timeoutMs = 20_000) {
  const end = Date.now() + timeoutMs
  while (Date.now() < end) {
    const result = await predicate()
    if (result) return result
    await delay(200)
  }
  assert.fail(`Timed out waiting for ${label}`)
}

test('account detail submits both email operations and reads C08 dispatch status', { timeout: 180_000 }, async (t) => {
  const origin = process.env.S06B_ORIGIN
  const fixturePath = process.env.S06B_FIXTURE_FILE
  const secretPath = process.env.S06B_SECRET_FILE
  const smtpEventsPath = process.env.S06B_SMTP_EVENTS_FILE
  const smtpHoldPath = process.env.S06B_SMTP_HOLD_FILE
  assert.match(origin ?? '', /^http:\/\/127\.0\.0\.1:\d+$/)
  assert.ok(fixturePath && secretPath && smtpEventsPath && smtpHoldPath,
    'task-owned fixture, signing key, private SMTP event, and hold paths are required')

  const actors = JSON.parse(readFileSync(fixturePath, 'utf8'))
  const actor = actors.owner
  const target = actors.mailTarget
  assert.ok(actor && target, 'isolated owner and synthetic mail target fixtures should exist')
  for (const key of ['id', 'email', 'access', 'refresh', 'password', 'totpSecret']) {
    assert.equal(typeof actor[key], 'string', `owner fixture should provide ${key}`)
  }
  for (const key of ['id', 'email']) assert.equal(typeof target[key], 'string', `mail target should provide ${key}`)
  const secret = readFileSync(secretPath, 'utf8').trim()
  assert.ok(secret.length > 0, 'task-owned web signing key should be available')
  const cookie = await encode({
    secret,
    token: {
      user: { id: actor.id, email: actor.email },
      tokens: { accessToken: actor.access, refreshToken: actor.refresh },
    },
    maxAge: 3600,
  })
  const browser = await chromium.launch({
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium',
    headless: true,
  })
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, reducedMotion: 'reduce' })
  t.after(async () => {
    if (existsSync(smtpHoldPath)) unlinkSync(smtpHoldPath)
    await context.close()
    await browser.close()
  })
  await context.addCookies([{
    name: 'next-auth.session-token', value: cookie, url: origin, httpOnly: true, sameSite: 'Lax',
  }])
  const page = await context.newPage()
  const requests = []
  const responses = []
  const pageErrors = []
  page.on('pageerror', error => pageErrors.push(error.name))
  page.on('request', request => {
    const url = new URL(request.url())
    if (url.origin === origin && url.pathname.startsWith('/api/bff/admin/')) {
      requests.push({ method: request.method(), path: url.pathname, search: url.search })
    }
  })
  page.on('response', response => {
    const url = new URL(response.url())
    if (url.origin === origin && url.pathname.startsWith('/api/bff/admin/')) {
      responses.push({ method: response.request().method(), path: url.pathname, status: response.status() })
    }
  })
  const response = await page.goto(`${origin}/admin/users/${target.id}`, { waitUntil: 'networkidle' })
  assert.equal(response?.status(), 200,
    `owner should open the synthetic target account detail; observed admin BFF responses ${JSON.stringify(responses)}`)
  await page.getByTestId('admin-user-detail-page').waitFor()
  const cases = [
    { target, action: /password recovery/i, path: `/api/bff/admin/users/${target.id}/password-recovery`, kind: 'recovery' },
    { target: actors.verification, action: /email verification/i, path: `/api/bff/admin/users/${actors.verification?.id}/email-verification`, kind: 'verification' },
  ]
  assert.ok(actors.verification?.id && actors.verification?.email, 'synthetic unverified target should exist')
  for (const item of cases) {
    const detailResponse = await page.goto(`${origin}/admin/users/${item.target.id}`, { waitUntil: 'networkidle' })
    assert.equal(detailResponse?.status(), 200, `owner should open the ${item.kind} synthetic target detail`)
    await page.getByTestId('admin-user-detail-page').waitFor()
    const detailEmail = page.getByTestId('admin-user-detail-email')
    await detailEmail.waitFor({ state: 'visible' })
    assert.equal(await detailEmail.textContent(), item.target.email, 'the visible detail should match the requested synthetic target')
    const priorEvents = readFileSync(smtpEventsPath, 'utf8').split('\n').filter(Boolean)
      .map(line => JSON.parse(line)).filter(event => event.recipient === item.target.email && event.kind === item.kind).length
    writeFileSync(smtpHoldPath, 'hold', { mode: 0o600 })
    const button = page.getByRole('button', { name: item.action })
    await button.waitFor({ state: 'visible' })
    await button.click()
    const dialog = page.getByRole('dialog')
    await dialog.waitFor({ state: 'visible' })
    await dialog.getByTestId('admin-confirm-access-password').fill(actor.password)
    await dialog.getByTestId('admin-confirm-access-totp').fill(totp(actor.totpSecret))
    const effectResponse = page.waitForResponse(response =>
      response.request().method() === 'POST' && new URL(response.url()).pathname === item.path)
    await dialog.getByTestId('admin-confirm-access-submit').click()
    const responseValue = await effectResponse
    assert.equal(responseValue.status(), 202, `${item.kind} operation should be durably accepted`)
    const receipt = await responseValue.json()
    assert.equal(receipt.acceptance, 'durable')
    assert.equal(receipt.dispatch_state, 'pending')
    assert.match(receipt.operation_id, /^[0-9a-f-]{36}$/i)
    const statusRow = page.locator(`[data-operation-id="${receipt.operation_id}"]`)
    await waitFor('committed pending-dispatch UI state', async () => {
      if (await statusRow.count() && /email dispatch pending/i.test(await statusRow.textContent() ?? '')) return true
      if (await dialog.isVisible() && /accepted and is awaiting dispatch/i.test(await dialog.textContent() ?? '')) return true
      return false
    })
    const durable = readOperation(receipt.operation_id)
    assert.equal(durable.status, 'committed')
    assert.equal(durable.proofs, 1)
    assert.equal(durable.consumed, 1)
    assert.equal(durable.intents, 1, 'durable email acceptance should create one intent before SMTP')
    assert.equal(durable.audits, 1, 'durable email acceptance should create one audit before SMTP')
    assert.equal(durable.dispatch_state, 'pending', 'held SMTP worker should remain pending after durable acceptance')
    assert.equal(requests.filter(request => request.method === 'POST' && request.path === item.path).length, 1,
      `exactly one ${item.kind} effect request should be dispatched`)
    assert.equal(requests.filter(request => request.method === 'POST' && request.path === '/api/bff/admin/operation-references').length,
      item.kind === 'recovery' ? 1 : 2, 'each action should prepare one registered C08 operation')
    if (await dialog.isVisible()) {
      await page.keyboard.press('Escape')
      await dialog.waitFor({ state: 'hidden' })
    }
    const statusButton = statusRow.getByTestId('admin-operation-email-dispatch-check')
    await statusButton.waitFor({ state: 'visible', timeout: 10_000 })
    const statusResponse = page.waitForResponse(response => {
      const url = new URL(response.url())
      return response.request().method() === 'GET'
        && url.pathname === `/api/bff/admin/operations/${receipt.operation_id}`
        && url.searchParams.get('version') === '2'
    })
    await statusButton.click()
    const status = await statusResponse
    assert.equal(status.status(), 200, 'read-only C08 dispatch status should be available')
    const statusReceipt = await status.json()
    assert.equal(statusReceipt.outcome, 'committed')
    assert.equal(statusReceipt.dispatch_state, 'pending', 'C08 should preserve pending while SMTP is held')
    assert.ok(requests.some(request => request.path === `/api/bff/admin/operations/${receipt.operation_id}`
      && request.search === '?version=2'), 'C08 read should carry the version 2 query')
    const currentEvents = readFileSync(smtpEventsPath, 'utf8').split('\n').filter(Boolean)
    const matchingEvents = currentEvents.map(line => JSON.parse(line)).filter(event =>
      event.recipient === item.target.email && event.kind === item.kind)
    assert.equal(matchingEvents.length, priorEvents, `held ${item.kind} intent must precede SMTP submission`)
    assert.equal(requests.filter(request => request.method === 'POST' && request.path === item.path).length, 1,
      `read-only status check must not replay the ${item.kind} effect`)
    unlinkSync(smtpHoldPath)
    await waitFor(`${item.kind} private SMTP event`, () => {
      const lines = readFileSync(smtpEventsPath, 'utf8').split('\n').filter(Boolean)
      return lines.map(line => JSON.parse(line)).filter(event => event.recipient === item.target.email && event.kind === item.kind).length
        === priorEvents + 1
    }, 35_000)
    await waitFor(`${item.kind} submitted C08 state`, async () => readOperation(receipt.operation_id).dispatch_state === 'submitted', 35_000)
    assert.equal(readOperation(receipt.operation_id).intents, 1, 'SMTP completion must not create a duplicate intent')
    const submittedStatusResponse = page.waitForResponse(response => {
      const url = new URL(response.url())
      return response.request().method() === 'GET'
        && url.pathname === `/api/bff/admin/operations/${receipt.operation_id}`
        && url.searchParams.get('version') === '2'
    })
    await statusButton.click()
    const submittedStatus = await submittedStatusResponse
    assert.equal(submittedStatus.status(), 200)
    const submittedReceipt = await submittedStatus.json()
    assert.equal(submittedReceipt.outcome, 'committed')
    assert.equal(submittedReceipt.dispatch_state, 'submitted')
    await statusRow.getByText(/email submitted to the delivery provider/i).waitFor({ state: 'visible' })
    assert.equal(requests.filter(request => request.method === 'POST' && request.path === item.path).length, 1,
      'a second read-only C08 check must not replay the effect')
  }
  assert.deepEqual(pageErrors, [], 'real Chromium should not observe uncaught page exceptions')
  assert.ok(responses.every(response => response.status < 500), 'admin BFF requests should not return server failures')
})
