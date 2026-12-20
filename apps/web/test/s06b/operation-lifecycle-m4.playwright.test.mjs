import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { chromium } from '@playwright/test'
import nextAuthJwt from 'next-auth/jwt'

const operationStatus = id => `/api/bff/admin/operations/${id}?version=2`
const operationFixture = process.env.S06B_OPERATION_FIXTURE
const smtpEventsFile = process.env.S06B_SMTP_EVENTS_FILE
const smtpHoldFile = process.env.S06B_SMTP_HOLD_FILE

function totp(secret) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const digest = createHmac('sha1', Buffer.from(secret, 'hex')).update(counter).digest()
  return String((digest.readUInt32BE(digest.at(-1) & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

function fixtureValue(actors, label) {
  const actor = actors?.[label]
  assert.ok(actor && typeof actor === 'object', `The ${label} isolated fixture should exist`)
  for (const key of ['id', 'session', 'access', 'refresh', 'email', 'password', 'totpSecret']) {
    assert.equal(typeof actor[key], 'string', `The ${label} isolated fixture should contain ${key}`)
    assert.ok(actor[key].length > 0, `The ${label} isolated fixture should contain a nonempty ${key}`)
  }
  return actor
}

function targetValue(actors, label) {
  const target = actors?.[label]
  assert.ok(target && typeof target === 'object', `The ${label} synthetic target should exist`)
  assert.equal(typeof target.id, 'string', `The ${label} synthetic target should contain an ID`)
  assert.equal(typeof target.email, 'string', `The ${label} synthetic target should contain an email`)
  return target
}

function runFixtureCommand(args) {
  const result = spawnSync(operationFixture, args, { encoding: 'utf8', maxBuffer: 64 * 1024 })
  assert.equal(result.error, undefined, 'The task-owned operation fixture helper should start')
  assert.equal(result.status, 0, `The task-owned operation fixture helper should succeed (${result.status})`)
  return result.stdout.trim()
}

function operationEvidence(operationId) {
  const value = JSON.parse(runFixtureCommand(['read', operationId]))
  for (const key of ['status', 'target_status', 'proofs', 'consumed', 'audits', 'intents', 'dispatch_state']) {
    assert.ok(Object.hasOwn(value, key), `The isolated readback should include ${key}`)
  }
  return value
}

function expirePreparedOperation(operationId) {
  runFixtureCommand(['expire', operationId])
}

function smtpEventCount() {
  if (!existsSync(smtpEventsFile)) return 0
  const contents = readFileSync(smtpEventsFile, 'utf8')
  return contents === '' ? 0 : contents.split('\n').filter(Boolean).length
}

async function waitFor(label, predicate, timeoutMs = 20_000) {
  const end = Date.now() + timeoutMs
  while (Date.now() < end) {
    const value = await predicate()
    if (value) return value
    await delay(200)
  }
  assert.fail(`Timed out waiting for ${label}`)
}

async function waitSignal(label, signal, timeoutMs = 20_000) {
  let timer
  try {
    return await Promise.race([
      signal,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Timed out waiting for ${label}`)), timeoutMs)
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

async function operationRowDiagnostics(row, operationId) {
  const rowPresent = await row.count() > 0
  const text = rowPresent ? (await row.textContent())?.replace(operationId, '<operation-id>') ?? '' : ''
  const resolver = row.getByRole('button', { name: 'Resolve if expired' })
  const resolverCount = await resolver.count()
  return {
    rowPresent,
    text,
    resolverCount,
    resolverAriaDisabled: resolverCount ? await resolver.getAttribute('aria-disabled') : null,
  }
}

function actionPath(action, target) {
  const paths = {
    suspend_account: `/api/bff/admin/users/${target.id}/suspend`,
    disable_account: `/api/bff/admin/users/${target.id}/disable`,
    reactivate_account: `/api/bff/admin/users/${target.id}/reactivate`,
    send_password_recovery_email: `/api/bff/admin/users/${target.id}/password-recovery`,
    resend_email_verification: `/api/bff/admin/users/${target.id}/email-verification`,
  }
  const path = paths[action]
  assert.ok(path, `The test-only action ${action} should have an effect endpoint`)
  return path
}

function routePathMatcher(origin, path) {
  const expectedOrigin = new URL(origin).origin
  return url => url.origin === expectedOrigin && url.pathname === path
}

function actionUrl(origin, target, action, { status = 'active', verified = true, observeTargetId = target.id } = {}) {
  const params = new URLSearchParams({
    lifecycle: '2',
    action,
    targetId: target.id,
    email: target.email,
    verified: String(verified),
    role: 'user',
    status,
    observeTargetId,
  })
  return `${origin}/admin/s06b-action-modal-test?${params}`
}

test('M4 integrated lifecycle acceptance with exact sessions, lost replies, target deferral and private SMTP', { timeout: 240_000 }, async (t) => {
  const origin = process.env.S06B_ORIGIN
  const selectedCase = process.env.S06B_CASE
  assert.match(origin ?? '', /^http:\/\/127\.0\.0\.1:\d+$/)
  assert.ok(operationFixture, 'S06B_OPERATION_FIXTURE must identify the task-owned isolated readback helper')
  assert.ok(!selectedCase || ['reply-loss', 'pending-recovery', 'smtp'].includes(selectedCase),
    'The selected M4 case should be one of the independently runnable acceptance gates')
  if (!selectedCase || selectedCase === 'smtp') {
    assert.ok(smtpEventsFile, 'S06B_SMTP_EVENTS_FILE must identify the private SMTP sink event file')
    assert.ok(smtpHoldFile, 'S06B_SMTP_HOLD_FILE must identify the private SMTP hold control')
  }
  const actors = JSON.parse(readFileSync(process.env.S06B_FIXTURE_FILE, 'utf8'))
  const secret = readFileSync(process.env.S06B_SECRET_FILE, 'utf8').trim()
  assert.ok(secret.length > 0, 'The task-owned web signing key should be available')
  const ownerActor = fixtureValue(actors, 'owner')
  const alternateOwnerActor = fixtureValue(actors, 'ownerAlternate')
  const otherActor = fixtureValue(actors, 'admin')
  const targetA = targetValue(actors, 'targetA')
  const targetB = targetValue(actors, 'targetB')
  const targetC = targetValue(actors, 'targetC')
  const mailTarget = targetValue(actors, 'mailTarget')
  const verificationTarget = targetValue(actors, 'verification')
  assert.equal(alternateOwnerActor.id, ownerActor.id, 'The alternate credential fixture should represent the same actor')
  assert.notEqual(alternateOwnerActor.access, ownerActor.access, 'The alternate credential fixture should represent a distinct exact session')
  assert.notEqual(alternateOwnerActor.refresh, ownerActor.refresh, 'The alternate credential fixture should keep refresh authority session-specific')
  assert.equal(new Set([targetA.id, targetB.id, targetC.id, mailTarget.id, verificationTarget.id]).size, 5,
    'All task targets should be independent synthetic identities')

  const browser = await chromium.launch({
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium',
    headless: true,
  })
  const contexts = []
  let holdPresent = false
  t.after(async () => {
    if (holdPresent && existsSync(smtpHoldFile)) unlinkSync(smtpHoldFile)
    await Promise.all(contexts.map(context => context.close().catch(() => {})))
    await browser.close()
  })

  async function contextFor(actor, { denySessionStorage = true } = {}) {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, reducedMotion: 'reduce' })
    contexts.push(context)
    if (denySessionStorage) {
      await context.addInitScript(() => {
        Object.defineProperty(window, 'sessionStorage', {
          get() { throw new DOMException('Storage denied by the isolated acceptance fixture', 'SecurityError') },
        })
      })
    }
    const cookie = await nextAuthJwt.encode({
      secret,
      token: { user: { id: actor.id, email: actor.email }, tokens: { accessToken: actor.access, refreshToken: actor.refresh } },
      maxAge: 3600,
    })
    await context.addCookies([{
      name: 'next-auth.session-token',
      value: cookie,
      url: origin,
      httpOnly: true,
      sameSite: 'Lax',
    }])
    return context
  }

  async function pageFor(context, target, action, options) {
    const page = await context.newPage()
    page.setDefaultTimeout(12_000)
    const pageErrors = []
    const userReadRequests = new Map()
    let documentStatus
    page.on('pageerror', error => pageErrors.push(error.name))
    page.on('response', response => {
      if (response.request().isNavigationRequest()) documentStatus = response.status()
    })
    page.on('request', request => {
      if (request.method() !== 'GET') return
      const path = new URL(request.url()).pathname
      const match = path.match(/^\/api\/bff\/admin\/users\/([\da-f-]{36})$/)
      if (!match) return
      const id = match[1]
      userReadRequests.set(id, (userReadRequests.get(id) ?? 0) + 1)
    })
    let response
    try {
      response = await page.goto(actionUrl(origin, target, action, options))
    } catch (error) {
      assert.fail(`The isolated test route navigation failed with document status ${documentStatus ?? 'unobserved'} (${error.name})`)
    }
    assert.equal(response?.status(), 200, 'The isolated test-only route should load through the real Nuxt server')
    await page.getByTestId('s06b-open-modal').waitFor()
    return { page, pageErrors, userReadRequests }
  }

  async function submitFromModal(page, actor) {
    await page.getByTestId('s06b-open-modal').click()
    await page.getByTestId('admin-confirm-access-password').fill(actor.password)
    await page.getByTestId('admin-confirm-access-totp').fill(totp(actor.totpSecret))
    const preparation = page.waitForResponse(response =>
      new URL(response.url()).pathname === '/api/bff/admin/operation-references'
      && response.request().method() === 'POST',
    )
    await page.getByTestId('admin-confirm-access-submit').click()
    const response = await preparation
    const body = await response.json().catch(() => null)
    return { response, body }
  }

  async function readStatus(context, operationId) {
    const response = await context.request.get(origin + operationStatus(operationId))
    assert.equal(response.status(), 200, 'Owned operation status should be readable through the real BFF')
    assert.match(response.headers()['cache-control'] ?? '', /private.*no-store/)
    return response.json()
  }

  async function readTarget(context, target) {
    const response = await context.request.get(`${origin}/api/bff/admin/users/${target.id}`)
    assert.equal(response.status(), 200, 'The owner session should read the synthetic target through the real BFF')
    return response.json()
  }

  async function waitForResult(page, operationId, outcome) {
    await waitFor(`${operationId} ${outcome} UI result`, async () => {
      const text = await page.getByTestId('s06b-result').textContent()
      return text === `${operationId}:${outcome}`
    })
  }

  const ownerContext = await contextFor(ownerActor)
  const ownerPageA = await pageFor(ownerContext, targetA, 'suspend_account', { observeTargetId: targetB.id })
  const ownerPageB = await pageFor(ownerContext, targetB, 'suspend_account')
  const alternateContext = await contextFor(alternateOwnerActor)
  const adminContext = await contextFor(otherActor)

  if (!selectedCase || selectedCase === 'reply-loss') await t.test('committed effect reply loss remains recoverable while unrelated work proceeds', { timeout: 120_000 }, async () => {
    await waitFor('initial target A read', async () => (await ownerPageA.page.getByTestId('s06b-target-read').textContent()) === 'active')
    await waitFor('initial unrelated target read', async () => (await ownerPageA.page.getByTestId('s06b-observed-target-read').textContent()) === 'active')
    const targetAReadsBefore = ownerPageA.userReadRequests.get(targetA.id) ?? 0
    const targetBReadsBefore = ownerPageA.userReadRequests.get(targetB.id) ?? 0
    const effects = { A: 0, B: 0 }
    const effectA = actionPath('suspend_account', targetA)
    const effectB = actionPath('suspend_account', targetB)
    let operationAPath
    let operationBPath
    let allowARecovery = false
    let recoveryReads = 0
    let signalLostReply
    const lostReply = new Promise(resolve => { signalLostReply = resolve })
    let effectStatus
    await ownerPageA.page.route(routePathMatcher(origin, effectA), async route => {
      effects.A++
      try {
        const response = await route.fetch()
        effectStatus = response.status()
      } finally {
        await route.abort('failed').catch(() => undefined)
        signalLostReply()
      }
    })
    await ownerPageA.page.route(`${origin}/api/bff/admin/operations/**`, async route => {
      if (route.request().method() === 'GET') {
        const path = new URL(route.request().url()).pathname
        if (allowARecovery && operationAPath && path === operationAPath) {
          recoveryReads++
          return route.continue()
        }
        if (allowARecovery && operationBPath && path === operationBPath) return route.abort('failed')
        return route.abort('failed')
      }
      return route.continue()
    })
    const preparedA = await submitFromModal(ownerPageA.page, ownerActor)
    assert.equal(preparedA.response.status(), 200)
    const operationA = preparedA.body?.operation_id
    assert.match(operationA ?? '', /^[\da-f-]{36}$/)
    operationAPath = `/api/bff/admin/operations/${operationA}`
    await waitFor('A effect request to reach the real BFF', async () => effects.A === 1)
    await waitSignal('A browser reply loss after real dispatch', lostReply)
    assert.equal(effectStatus, 200, 'The real BFF and Rust effect should commit before its browser reply is dropped')
    const evidenceA = operationEvidence(operationA)
    assert.equal(evidenceA.status, 'committed', 'The Rust/PostgreSQL authority should show the effect committed')
    assert.equal(evidenceA.target_status, 'suspended')
    assert.equal(evidenceA.proofs, 1)
    assert.equal(evidenceA.consumed, 1)
    assert.equal(evidenceA.audits, 1)
    assert.equal((await readStatus(alternateContext, operationA)).outcome, 'unknown',
      'The same actor in a distinct exact session should not read the registered operation')
    assert.equal((await readStatus(adminContext, operationA)).outcome, 'unknown',
      'A different actor should not read the registered operation')

    await waitFor('A uncertainty retained in the owning session', async () =>
      /(?:outcome unknown|status unavailable)/i.test((await ownerPageA.page.locator(`[data-operation-id="${operationA}"]`).textContent()) ?? ''))
    await ownerPageB.page.route(`${origin}/api/bff/admin/operations/**`, async route => {
      if (route.request().method() === 'GET') return route.abort('failed')
      return route.continue()
    })
    await ownerPageB.page.reload()
    const unresolvedRowA = ownerPageB.page.locator(`[data-operation-id="${operationA}"]`)
    await waitFor('A unresolved in the second same-session tab', async () =>
      /(?:outcome unknown|status unavailable)/i.test((await unresolvedRowA.textContent()) ?? ''))
    await ownerPageB.page.route(routePathMatcher(origin, effectB), async route => {
      effects.B++
      return route.continue()
    })
    const preparedB = await submitFromModal(ownerPageB.page, ownerActor)
    assert.equal(preparedB.response.status(), 200)
    assert.match(preparedB.body?.operation_id ?? '', /^[\da-f-]{36}$/)
    operationBPath = `/api/bff/admin/operations/${preparedB.body.operation_id}`
    await waitForResult(ownerPageB.page, preparedB.body.operation_id, 'committed')
    const evidenceB = operationEvidence(preparedB.body.operation_id)
    assert.equal(evidenceB.status, 'committed')
    assert.equal(evidenceB.target_status, 'suspended')
    assert.equal(evidenceB.proofs, 1)
    assert.equal(evidenceB.consumed, 1)
    assert.equal(evidenceB.audits, 1)
    await waitFor('A uncertainty retained after unrelated work', async () =>
      /(?:outcome unknown|status unavailable)/i.test((await ownerPageA.page.locator(`[data-operation-id="${operationA}"]`).textContent()) ?? ''))
    assert.equal(effects.A, 1, 'A should have exactly one dispatched effect request')
    assert.equal(effects.B, 1, 'Unrelated B should have exactly one dispatched effect request')

    allowARecovery = true
    const operationRow = ownerPageA.page.locator(`[data-operation-id="${operationA}"]`)
    const retry = operationRow.getByRole('button', { name: 'Check status' })
    if (await retry.isVisible()) await retry.click()
    await operationRow.getByText('Committed', { exact: true }).waitFor()
    assert.ok(recoveryReads > 0, 'The original operation should recover through a real versioned C08 GET')
    await waitFor('selective refresh of affected target A', async () =>
      (ownerPageA.userReadRequests.get(targetA.id) ?? 0) > targetAReadsBefore)
    assert.equal(ownerPageA.userReadRequests.get(targetB.id) ?? 0, targetBReadsBefore,
      'A commit should not refresh a different target detail')
    assert.equal(await ownerPageA.page.getByTestId('s06b-target-read').textContent(), 'suspended')
    assert.equal(await ownerPageA.page.getByTestId('s06b-observed-target-read').textContent(), 'active')
    assert.deepEqual(ownerPageA.pageErrors, [])
    assert.deepEqual(ownerPageB.pageErrors, [])
  })

  if (!selectedCase || selectedCase === 'pending-recovery') await t.test('registered pending work is shared across tabs, blocks only its target and recovers after terminal proof', { timeout: 120_000 }, async caseTest => {
    const pendingContext = await contextFor(ownerActor)
    const pendingPageA = await pageFor(pendingContext, targetC, 'suspend_account')
    const pendingPageB = await pageFor(pendingContext, targetC, 'suspend_account')
    const effectC = actionPath('suspend_account', targetC)
    let heldEffectCount = 0
    let releaseEffect
    const effectGate = new Promise(resolve => { releaseEffect = resolve })
    let signalEffectDropped
    const effectDropped = new Promise(resolve => { signalEffectDropped = resolve })
    let effectReached
    const effectSeen = new Promise(resolve => { effectReached = resolve })
    caseTest.after(() => { releaseEffect() })
    await pendingPageA.page.route(routePathMatcher(origin, effectC), async route => {
      heldEffectCount++
      effectReached()
      await effectGate
      try {
        await route.abort('failed')
      } finally {
        signalEffectDropped()
      }
    })
    const preparedA = await submitFromModal(pendingPageA.page, ownerActor)
    assert.equal(preparedA.response.status(), 200)
    const operationA = preparedA.body?.operation_id
    assert.match(operationA ?? '', /^[\da-f-]{36}$/)
    await waitSignal('the pending A effect request gate', effectSeen)
    assert.equal((await readStatus(ownerContext, operationA)).outcome, 'pending',
      'The real BFF should report A as pending while the effect submission is held before forwarding')
    const pendingRow = pendingPageB.page.locator(`[data-operation-id="${operationA}"]`)
    await waitFor('live same-session cross-tab discovery of A', async () => {
      if (await pendingRow.count() === 0) return false
      return /Pending/.test((await pendingRow.textContent()) ?? '')
    })
    await pendingPageB.page.reload()
    await pendingRow.getByText('Pending', { exact: true }).waitFor()

    const conflictEffects = []
    pendingPageB.page.on('request', request => {
      if (request.method() === 'POST' && new URL(request.url()).pathname === effectC) conflictEffects.push(request.url())
    })
    const conflict = await submitFromModal(pendingPageB.page, ownerActor)
    assert.equal(conflict.response.status(), 409, 'The trusted registration boundary should defer same-target C')
    assert.equal(heldEffectCount, 1)
    assert.equal(conflictEffects.length, 0, 'Same-target C must not dispatch an effect request')
    assert.equal(operationEvidence(operationA).status, 'prepared')
    await pendingPageB.page.getByTestId('admin-confirm-access-cancel').click()
    await pendingPageB.page.getByTestId('admin-confirm-access-dialog').waitFor({ state: 'hidden' })

    const currentTarget = await readTarget(pendingContext, targetA)
    const unrelatedAction = currentTarget.status === 'suspended' ? 'reactivate_account' : 'suspend_account'
    const resultingStatus = currentTarget.status === 'suspended' ? 'active' : 'suspended'
    const unrelatedPage = await pageFor(pendingContext, targetA, unrelatedAction, { status: currentTarget.status, verified: true })
    const unrelated = await submitFromModal(unrelatedPage.page, ownerActor)
    assert.equal(unrelated.response.status(), 200)
    await waitForResult(unrelatedPage.page, unrelated.body.operation_id, 'committed')
    const unrelatedEvidence = operationEvidence(unrelated.body.operation_id)
    assert.equal(unrelatedEvidence.status, 'committed')
    assert.equal(unrelatedEvidence.target_status, resultingStatus)
    assert.equal(unrelatedEvidence.proofs, 1)
    assert.equal(unrelatedEvidence.consumed, 1)
    assert.equal(unrelatedEvidence.audits, 1)
    assert.equal(operationEvidence(operationA).status, 'prepared', 'Unrelated work should leave A pending')

    releaseEffect()
    await waitSignal('the dropped A effect request', effectDropped)
    const pendingA = operationEvidence(operationA)
    assert.equal(pendingA.status, 'prepared')
    assert.equal(pendingA.target_status, 'active')
    assert.equal(pendingA.proofs, 0)
    assert.equal(pendingA.consumed, 0)
    assert.equal(pendingA.audits, 0)
    expirePreparedOperation(operationA)
    assert.equal((await readStatus(pendingContext, operationA)).outcome, 'pending',
      'Expiry should leave the owned operation pending until explicit recovery')
    const beforeReload = await operationRowDiagnostics(pendingRow, operationA)
    await pendingPageB.page.reload()
    await pendingRow.getByText('Pending', { exact: true }).waitFor()
    const resolveButton = pendingRow.getByRole('button', { name: 'Resolve if expired' })
    let afterReload
    await waitFor('explicit resolver control enabled after expiry refresh', async () => {
      afterReload = await operationRowDiagnostics(pendingRow, operationA)
      if (await resolveButton.count() === 0) return false
      return (await resolveButton.getAttribute('aria-disabled')) !== 'true'
    }, 12_000).catch(error => assert.fail(`${error.message}; before-reload=${JSON.stringify(beforeReload)}; after-reload=${JSON.stringify(afterReload)}`))
    const observedResolveRequests = []
    pendingPageB.page.on('request', request => {
      const url = new URL(request.url())
      if (request.method() === 'POST' && url.pathname.endsWith('/resolve')) {
        observedResolveRequests.push(`POST /api/bff/admin/operations/:id/resolve?version=${url.searchParams.get('version') ?? 'none'}`)
      }
    })
    const resolveResponse = pendingPageB.page.waitForResponse(response => {
      const url = new URL(response.url())
      return url.pathname === `/api/bff/admin/operations/${operationA}/resolve`
        && url.searchParams.get('version') === '2'
        && response.request().method() === 'POST'
    })
    await resolveButton.focus()
    await resolveButton.press('Enter')
    let resolved
    try {
      resolved = await resolveResponse
    } catch {
      assert.fail(`No versioned resolve response arrived; observed ${observedResolveRequests.join(', ') || 'no resolve POST'}`)
    }
    assert.equal(resolved.status(), 200)
    assert.equal((await resolved.json()).outcome, 'not_executed')
    assert.equal(operationEvidence(operationA).status, 'not_executed')
    assert.equal(operationEvidence(operationA).proofs, 0)
    assert.equal(operationEvidence(operationA).consumed, 0)
    assert.equal(operationEvidence(operationA).audits, 0)

    await pendingPageB.page.reload()
    const eligible = await submitFromModal(pendingPageB.page, ownerActor)
    assert.equal(eligible.response.status(), 200, 'A terminal not-executed operation should release its target reservation')
    await waitForResult(pendingPageB.page, eligible.body.operation_id, 'committed')
    const terminalEffect = operationEvidence(eligible.body.operation_id)
    assert.equal(terminalEffect.status, 'committed')
    assert.equal(terminalEffect.target_status, 'suspended')
    assert.equal(terminalEffect.proofs, 1)
    assert.equal(terminalEffect.consumed, 1)
    assert.equal(terminalEffect.audits, 1)
    assert.deepEqual(pendingPageA.pageErrors, [])
    assert.deepEqual(pendingPageB.pageErrors, [])
  })

  if (!selectedCase || selectedCase === 'smtp') await t.test('private SMTP distinguishes durable acceptance from sink delivery for both email actions', { timeout: 120_000 }, async () => {
    const pageContext = await contextFor(ownerActor)
    const mailCases = [
      { target: mailTarget, action: 'send_password_recovery_email', verified: true },
      { target: verificationTarget, action: 'resend_email_verification', verified: false },
    ]
    for (const { target, action, verified } of mailCases) {
      const { page, pageErrors } = await pageFor(pageContext, target, action, { verified })
      const baselineEvents = smtpEventCount()
      writeFileSync(smtpHoldFile, 'hold', { mode: 0o600 })
      holdPresent = true
      let operationId = ''
      try {
        const prepared = await submitFromModal(page, ownerActor)
        assert.equal(prepared.response.status(), 200)
        operationId = prepared.body?.operation_id ?? ''
        assert.match(operationId, /^[\da-f-]{36}$/)
        await waitFor(`${action} durable UI receipt`, async () => {
          const text = await page.getByTestId('s06b-result').textContent()
          return text?.startsWith(`${operationId}:committed`) === true
        })
        const durable = operationEvidence(operationId)
        assert.equal(durable.status, 'committed', 'The operation receipt should be durable before SMTP delivery')
        assert.equal(durable.proofs, 1)
        assert.equal(durable.consumed, 1)
        assert.equal(durable.audits, 1)
        assert.equal(durable.intents, 1)
        assert.equal(durable.dispatch_state, 'pending', 'The held worker should remain pending after durable acceptance')
        const durableStatus = await readStatus(pageContext, operationId)
        assert.equal(durableStatus.outcome, 'committed')
        assert.equal(durableStatus.dispatch_state, 'pending', 'Versioned C08 should distinguish a durable receipt from SMTP delivery')
        assert.equal(smtpEventCount(), baselineEvents, 'Durable acceptance must not be presented as SMTP sink delivery')
      } finally {
        if (existsSync(smtpHoldFile)) unlinkSync(smtpHoldFile)
        holdPresent = false
      }
      await waitFor(`${action} private SMTP sink acceptance`, async () => smtpEventCount() === baselineEvents + 1, 35_000)
      await waitFor(`${action} versioned C08 worker completion`, async () =>
        (await readStatus(pageContext, operationId)).dispatch_state === 'submitted', 35_000)
      const delivered = operationEvidence(operationId)
      assert.equal(delivered.status, 'committed')
      assert.equal(delivered.intents, 1, 'Worker completion must not create a duplicate durable intent')
      assert.equal(delivered.dispatch_state, 'submitted', 'The worker should retain its submitted state after SMTP sink acceptance')
      assert.deepEqual(pageErrors, [])
    }
  })
})
