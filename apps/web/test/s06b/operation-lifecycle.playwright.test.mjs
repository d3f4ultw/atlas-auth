import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import nextAuthJwt from 'next-auth/jwt'

const references = '/api/bff/admin/operation-references?version=2'
const operationStatus = id => `/api/bff/admin/operations/${id}?version=2`

function totp(secret) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const digest = createHmac('sha1', Buffer.from(secret, 'hex')).update(counter).digest()
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

function suspendIntent(target) {
  return {
    action: 'suspend_account',
    target_user_id: target.id,
    expected_target: { assigned_role: 'user', status: 'active', email_verified: true, email: target.email },
    parameters: {},
  }
}

function classifyHydrationWarning(text) {
  const message = text.toLowerCase()
  if (/hydration completed.*mismatch|contains mismatches/.test(message)) return 'completed-with-mismatches'
  if (/text content|text node|text.*mismatch|mismatch.*text/.test(message)) return 'text-content'
  if (/children?.*mismatch|mismatch.*children?/.test(message)) return 'children'
  if (/attribute.*mismatch|mismatch.*attribute/.test(message)) return 'attribute'
  if (/class.*mismatch|mismatch.*class/.test(message)) return 'class'
  if (/style.*mismatch|mismatch.*style/.test(message)) return 'style'
  if (/node.*mismatch|mismatch.*node/.test(message)) return 'node'
  return 'other'
}

test('M3 recovers independent operations and confirms through the real versioned BFF', { timeout: 90_000 }, async (t) => {
  const origin = process.env.S06B_ORIGIN
  assert.match(origin ?? '', /^http:\/\/127\.0\.0\.1:\d+$/)
  const actors = JSON.parse(readFileSync(process.env.S06B_FIXTURE_FILE, 'utf8'))
  const secret = readFileSync(process.env.S06B_SECRET_FILE, 'utf8').trim()
  const browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
  t.after(() => browser.close())

  async function contextFor(actor) {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, reducedMotion: 'reduce' })
    t.after(() => context.close())
    const value = await nextAuthJwt.encode({
      secret,
      token: { user: { id: actor.id, email: actor.email }, tokens: { accessToken: actor.access, refreshToken: actor.refresh } },
      maxAge: 3600,
    })
    await context.addCookies([{ name: 'next-auth.session-token', value, url: origin, httpOnly: true, sameSite: 'Lax' }])
    return context
  }

  const owner = await contextFor(actors.owner)
  await owner.addInitScript(() => {
    Object.defineProperty(window, 'sessionStorage', { get() { throw new DOMException('Storage denied', 'SecurityError') } })
  })

  const headers = { origin, 'content-type': 'application/json' }
  const prepare = async (target) => {
    const response = await owner.request.post(origin + references, { headers, data: suspendIntent(target) })
    assert.equal(response.status(), 200, 'restricted Rust preparation should succeed')
    assert.equal(response.headers()['cache-control'], 'private, no-store')
    const body = await response.json()
    assert.equal(body.version, 2)
    assert.match(body.operation_id, /^[\da-f-]{36}$/)
    return body.operation_id
  }
  const first = await prepare(actors.m3Target)
  const second = await prepare(actors.m3Spare)
  assert.notEqual(first, second)

  const foreign = await contextFor(actors.admin)
  const read = async (context, id) => {
    const response = await context.request.get(origin + operationStatus(id))
    assert.equal(response.status(), 200)
    assert.equal(response.headers()['cache-control'], 'private, no-store')
    return response.json()
  }
  assert.equal((await read(foreign, first)).outcome, 'unknown')
  assert.equal((await read(foreign, '00000000-0000-4000-8000-000000003334')).outcome, 'unknown')
  assert.equal((await read(owner, first)).outcome, 'pending')
  const resolveUrl = origin + `/api/bff/admin/operations/${first}/resolve?version=2`
  const nonEmpty = await owner.request.post(resolveUrl, { headers, data: {} })
  assert.equal(nonEmpty.status(), 400)
  const crossOrigin = await owner.request.post(resolveUrl, { headers: { origin: 'https://elsewhere.invalid' } })
  assert.equal(crossOrigin.status(), 403)
  const resolvedEarly = await owner.request.post(resolveUrl, { headers: { origin } })
  assert.equal(resolvedEarly.status(), 200)
  assert.deepEqual(await resolvedEarly.json(), { operation_id: first, outcome: 'pending' })
  const legacy = await owner.request.get(origin + '/api/bff/admin/operations/' + first)
  assert.equal(legacy.status(), 200)
  assert.deepEqual(await legacy.json(), { operation_id: first, outcome: 'unknown' })

  const page = await owner.newPage()
  page.setDefaultTimeout(12_000)
  const pageErrors = []
  const hydrationWarnings = []
  let browserPhase = 'direct-load'
  page.on('pageerror', error => pageErrors.push(error.name))
  page.on('console', message => {
    const text = message.text()
    if (/hydration|hydrated|server rendered/i.test(text)) {
      hydrationWarnings.push({
        type: message.type(),
        category: classifyHydrationWarning(text),
        phase: browserPhase,
      })
    }
  })
  const target = actors.m3Target2
  const harness = `${origin}/admin/s06b-action-modal-test?lifecycle=2&targetId=${target.id}&email=${encodeURIComponent(target.email)}&verified=true`
  const row = id => page.locator(`[data-operation-id="${id}"]`)
  const panel = page.getByTestId('admin-operation-status-panel')
  let reads = 0
  let posts = 0
  page.on('request', request => {
    if (request.url().endsWith(operationStatus(first)) && request.method() === 'GET') reads++
    if (request.method() === 'POST' && request.url().includes('/api/bff/admin/')) posts++
  })

  const document = await page.goto(harness)
  assert.equal(document.status(), 200)
  const html = await document.text()
  assert.equal(html.includes(first) || html.includes(second), false)
  await panel.waitFor()
  await row(first).getByText('Pending', { exact: true }).waitFor()
  await row(second).getByText('Pending', { exact: true }).waitFor()

  browserPhase = 'client-navigation'
  await page.getByRole('link', { name: 'Users', exact: true }).click()
  await page.waitForURL('**/admin/users')
  await row(first).getByText('Pending', { exact: true }).waitFor()
  browserPhase = 'history-back'
  await page.goBack()
  await page.waitForURL('**/admin/s06b-action-modal-test?**')
  browserPhase = 'reload'
  await page.reload()
  await row(first).getByText('Pending', { exact: true }).waitFor()
  await row(second).getByText('Pending', { exact: true }).waitFor()

  const beforeReads = reads
  browserPhase = 'explicit-status-check'
  const check = row(first).getByRole('button', { name: 'Check status' })
  await check.focus()
  const checked = page.waitForResponse(response =>
    response.url().endsWith(operationStatus(first)) && response.request().method() === 'GET',
  )
  await check.press('Enter')
  assert.equal((await checked).status(), 200)
  await row(first).getByText('Pending', { exact: true }).waitFor()
  await page.waitForFunction(element => document.activeElement === element, await check.elementHandle())
  assert.equal(reads, beforeReads + 1)
  assert.equal(posts, 0, 'status retry must remain GET-only')

  browserPhase = 'explicit-resolution'
  const checkedDeadline = page.waitForResponse(response => response.url() === resolveUrl && response.request().method() === 'POST')
  await row(first).getByRole('button', { name: 'Resolve if expired' }).click()
  assert.equal((await checkedDeadline).status(), 200)
  await row(first).getByText('Pending', { exact: true }).waitFor()
  assert.equal(posts, 1, 'explicit resolution checks the original operation only')

  browserPhase = 'locale-change'
  await page.getByTestId('s06b-toggle-locale').click()
  await row(first).getByText('Pendiente', { exact: true }).waitFor()
  await page.getByTestId('s06b-toggle-locale').click()
  await row(first).getByText('Pending', { exact: true }).waitFor()
  browserPhase = 'confirmation'
  await page.getByTestId('s06b-open-modal').click()
  const password = page.getByTestId('admin-confirm-access-password')
  await password.waitFor()
  await page.waitForFunction(element => document.activeElement === element, await password.elementHandle())
  await password.fill(actors.owner.password)
  await page.getByTestId('admin-confirm-access-totp').fill(totp(actors.owner.totpSecret))
  await page.getByTestId('admin-confirm-access-submit').click()
  const result = page.getByTestId('s06b-result')
  await expect(result).toHaveText(/:committed$/)
  const committedId = (await result.textContent()).split(':', 1)[0]
  assert.equal((await read(owner, committedId)).outcome, 'committed')
  assert.equal((await read(owner, first)).outcome, 'pending')
  assert.equal((await read(owner, second)).outcome, 'pending')
  assert.equal(posts, 3, 'one resolution, one registered preparation, and one effect request')
  assert.deepEqual(pageErrors, [])
  assert.deepEqual(hydrationWarnings, [])
})
