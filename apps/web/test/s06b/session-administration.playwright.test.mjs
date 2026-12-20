import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = process.env.B05_WEB_BASE_URL ?? 'http://127.0.0.1:49203'
const fixturePath = process.env.B05_FIXTURE_PATH
const secretPath = process.env.B05_AUTHJS_SECRET_FILE
const readbackUrl = process.env.B05_API_READBACK_URL
const databaseName = process.env.B05_API_DB
const psqlPath = process.env.B05_PSQL
const cookieName = 'next-auth.session-token'

let fixtures
let secret
let browser

function fixture(label) {
  const value = fixtures?.[label]
  assert.ok(value && typeof value === 'object', `the synthetic ${label} fixture should exist`)
  return value
}

function assertUuid(value, description) {
  assert.match(value, /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i, description)
  return value
}

function assertLoopbackUrl(value, description) {
  const url = new URL(value)
  assert.ok(['127.0.0.1', '::1', 'localhost'].includes(url.hostname), `${description} must use explicit loopback`)
  return url
}

async function authenticatedContext(label) {
  const actor = fixture(label)
  const token = await encode({
    secret,
    token: { user: { id: actor.id, email: actor.email }, tokens: { accessToken: actor.access, refreshToken: actor.refresh } },
    maxAge: 3600,
  })
  const context = await browser.newContext({ viewport: { width: 1440, height: 960 } })
  await context.addCookies([{
    name: cookieName, value: token, url: origin, httpOnly: true, sameSite: 'Lax',
  }])
  return context
}

async function getJson(context, path) {
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  return { response, text, body: JSON.parse(text) }
}

function readSessionEvidence(targetId) {
  assert.ok(readbackUrl, 'B05_API_READBACK_URL must identify the isolated read-only PostgreSQL role')
  assertUuid(targetId, 'target id should be a UUID')
  const url = new URL(readbackUrl)
  assert.ok(['127.0.0.1', '::1', 'localhost'].includes(url.hostname), 'PostgreSQL readback must use loopback')
  assert.equal(decodeURIComponent(url.pathname.slice(1)), databaseName, 'PostgreSQL readback must target B05_API_DB')
  assert.match(databaseName, /^aa_s06b_b05_api_[a-z0-9_]+$/, 'readback must use a task-owned B05 database')
  assert.ok(psqlPath, 'B05_PSQL must identify the native psql executable')
  const result = spawnSync(psqlPath, [
    '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', url.hostname,
    '-p', url.port || '5432', '-U', decodeURIComponent(url.username), '-d', decodeURIComponent(url.pathname.slice(1)),
  ], {
    input: `SELECT json_agg(json_build_object(
      'id', session.id,
      'revoked', session.revoked_at IS NOT NULL,
      'live_refresh', (SELECT count(*) FROM public.refresh_tokens AS refresh
        WHERE refresh.session_id = session.id AND refresh.revoked_at IS NULL
          AND refresh.expires_at > clock_timestamp())
    ) ORDER BY session.created_at DESC, session.id DESC)
      FROM public.sessions AS session WHERE session.user_id = '${targetId}'::uuid;\n`,
    encoding: 'utf8', timeout: 15_000,
    env: { ...process.env, PGPASSWORD: decodeURIComponent(url.password), PGCONNECT_TIMEOUT: '5' },
  })
  assert.equal(result.status, 0, 'isolated PostgreSQL readback should complete')
  return JSON.parse(result.stdout.trim())
}

function readOperationEvidence(operationId, actorId, actorSessionId, targetId, selectedId) {
  assert.ok(readbackUrl)
  for (const [value, label] of [[operationId, 'operation id'], [actorId, 'actor id'], [actorSessionId, 'actor session id'], [targetId, 'target id'], [selectedId, 'selected session id']]) {
    assertUuid(value, `${label} should be a UUID`)
  }
  const url = new URL(readbackUrl)
  assert.ok(['127.0.0.1', '::1', 'localhost'].includes(url.hostname), 'PostgreSQL readback must use loopback')
  assert.equal(decodeURIComponent(url.pathname.slice(1)), databaseName, 'PostgreSQL readback must target B05_API_DB')
  assert.match(databaseName, /^aa_s06b_b05_api_[a-z0-9_]+$/, 'readback must use a task-owned B05 database')
  assert.ok(psqlPath, 'B05_PSQL must identify the native psql executable')
  const result = spawnSync(psqlPath, [
    '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-h', url.hostname,
    '-p', url.port || '5432', '-U', decodeURIComponent(url.username), '-d', decodeURIComponent(url.pathname.slice(1)),
  ], {
    input: `SELECT json_build_object(
      'proof_count', (SELECT count(*) FROM public.administrative_action_proofs
        WHERE id = '${operationId}'::uuid AND actor_user_id = '${actorId}'::uuid
          AND actor_session_id = '${actorSessionId}'::uuid AND target_user_id = '${targetId}'::uuid
          AND action = 'revoke_session' AND consumed_at IS NOT NULL),
      'audit_count', (SELECT count(*) FROM public.administrative_audit_events
        WHERE correlation_id = '${operationId}'::uuid AND actor_user_id = '${actorId}'::uuid
          AND actor_session_id = '${actorSessionId}'::uuid AND target_user_id = '${targetId}'::uuid
          AND action = 'sessions_revoked' AND outcome = 'success' AND reason = 'session_revocation'
          AND target_session_id = '${selectedId}'::uuid),
      'committed_count', (SELECT count(*) FROM public.administrative_operation_lifecycle
        WHERE operation_id = '${operationId}'::uuid AND actor_user_id = '${actorId}'::uuid
          AND actor_session_id = '${actorSessionId}'::uuid AND target_user_id = '${targetId}'::uuid
          AND action = 'revoke_session' AND status = 'committed')
    );\n`,
    encoding: 'utf8', timeout: 15_000,
    env: { ...process.env, PGPASSWORD: decodeURIComponent(url.password), PGCONNECT_TIMEOUT: '5' },
  })
  assert.equal(result.status, 0, 'operation evidence readback should complete')
  return JSON.parse(result.stdout.trim())
}

function currentTotp(secretHex, now = Date.now()) {
  const key = Buffer.from(secretHex, 'hex')
  assert.ok(key.length >= 10, 'synthetic TOTP material should be valid')
  const message = Buffer.alloc(8)
  message.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)))
  const digest = createHmac('sha1', key).update(message).digest()
  const offset = digest[digest.length - 1] & 0x0f
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

before(async () => {
  assert.ok(fixturePath && secretPath, 'private fixture and Auth.js secret paths must be configured')
  fixtures = JSON.parse(readFileSync(fixturePath, 'utf8'))
  secret = readFileSync(secretPath, 'utf8').trim()
  assertLoopbackUrl(origin, 'B05_WEB_BASE_URL')
  assertLoopbackUrl(process.env.B05_API_BASE_URL, 'B05_API_BASE_URL')
  assert.ok(readbackUrl && databaseName, 'isolated B05 database details must be present')
  assert.ok(secret.length >= 32)
  for (const label of ['owner', 'support', 'target', 'sibling', 'other']) fixture(label)
  browser = await chromium.launch({ executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ?? '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
  fixtures = undefined
  secret = undefined
})

test('B05 owner manages one exact live session while Support and C04 stay minimized', { timeout: 180_000 }, async t => {
  const target = fixture('target')
  const owner = fixture('owner')
  const ownerContext = await authenticatedContext('owner')
  t.after(() => ownerContext.close())

  const c04Before = await getJson(ownerContext,
    `/api/bff/admin/users/${target.id}/sessions?limit=20&offset=0`)
  assert.equal(c04Before.response.status(), 200)
  assert.deepEqual(Object.keys(c04Before.body).sort(), ['has_more', 'items', 'limit', 'offset'])
  assert.equal(c04Before.body.items.length, 20)
  assert.ok(c04Before.body.items.every(item => !Object.hasOwn(item, 'management_id')))
  assert.ok(c04Before.body.items.every(item => !Object.hasOwn(item, 'session_id')))

  const managementBefore = await getJson(ownerContext,
    `/api/bff/admin/users/${target.id}/manageable-sessions?limit=20&offset=0`)
  assert.equal(managementBefore.response.status(), 200)
  assert.equal(managementBefore.body.limit, 20)
  assert.equal(managementBefore.body.offset, 0)
  assert.equal(managementBefore.body.items.length, 20)
  assert.equal(managementBefore.body.has_more, true)
  assert.ok(managementBefore.body.items.every(item => Object.keys(item).sort().join(',')
    === 'created_at,device_category,expires_at,last_seen_at,management_id,state'))
  const selectedId = managementBefore.body.items[0].management_id
  assert.equal(selectedId, target.session, 'newest synthetic target session should be the selected first row')

  const supportContext = await authenticatedContext('support')
  t.after(() => supportContext.close())
  const supportManagement = await getJson(supportContext,
    `/api/bff/admin/users/${target.id}/manageable-sessions?limit=20&offset=0`)
  assert.equal(supportManagement.response.status(), 403)
  const supportPage = await supportContext.newPage()
  const supportRequests = []
  supportPage.on('request', request => {
    if (new URL(request.url()).pathname.endsWith('/manageable-sessions')) supportRequests.push(request.url())
  })
  const supportResponse = await supportPage.goto(`${origin}/admin/users/${target.id}`, { waitUntil: 'domcontentloaded' })
  assert.equal(supportResponse?.status(), 200)
  const supportHtml = await supportResponse.text()
  assert.ok(!supportHtml.includes(target.session), 'Support SSR must not serialize a target management selector')
  assert.ok(!supportHtml.includes(fixture('sibling').session), 'Support SSR must not serialize a sibling management selector')
  await supportPage.getByTestId('admin-user-sessions-table').waitFor()
  await supportPage.waitForTimeout(500)
  assert.equal(await supportPage.getByTestId('admin-manageable-sessions').count(), 0)
  assert.deepEqual(supportRequests, [])
  await supportPage.close()

  const beforeState = readSessionEvidence(target.id)
  assert.ok(Array.isArray(beforeState) && beforeState.length >= 22)
  const selectedBefore = beforeState.find(row => row.id === selectedId)
  const siblingBefore = beforeState.find(row => row.id === fixture('sibling').session)
  assert.ok(selectedBefore && !selectedBefore.revoked && selectedBefore.live_refresh >= 1)
  assert.ok(siblingBefore && !siblingBefore.revoked && siblingBefore.live_refresh >= 1)

  const page = await ownerContext.newPage()
  const managementRequests = []
  const revokeRequests = []
  page.on('request', request => {
    const url = new URL(request.url())
    if (url.pathname.endsWith('/manageable-sessions')) managementRequests.push(url.searchParams.get('offset'))
    if (url.pathname.includes('/sessions/') && url.pathname.endsWith('/revoke')) {
      const body = request.postDataJSON()
      revokeRequests.push({
        url: url.pathname,
        referenceVersion: body.operation_reference?.version,
        targetEmail: body.expected_target?.email,
        targetStatus: body.expected_target?.status,
      })
    }
  })
  const response = await page.goto(`${origin}/admin/users/${target.id}`, { waitUntil: 'domcontentloaded' })
  assert.equal(response?.status(), 200)
  await page.getByTestId('admin-manageable-sessions-table').waitFor()
  assert.deepEqual(managementRequests, ['0'], 'client should fetch page one only after Owner authority admission')
  const serverHtml = await response.text()
  assert.ok(!serverHtml.includes(selectedId), 'SSR HTML must not serialize a management selector')
  assert.equal(await page.locator(`[data-management-id="${selectedId}"]`).count(), 0,
    'management selectors must not appear in DOM attributes')

  const nextPage = page.waitForResponse(result => {
    const url = new URL(result.url())
    return url.pathname.endsWith('/manageable-sessions') && url.searchParams.get('offset') === '20'
  })
  await page.getByTestId('admin-manageable-sessions').getByRole('button', { name: 'Next' }).click()
  assert.equal((await nextPage).status(), 200)
  assert.deepEqual(managementRequests, ['0', '20'])
  const secondPageIds = (await getJson(ownerContext,
    `/api/bff/admin/users/${target.id}/manageable-sessions?limit=20&offset=20`)).body.items.map(item => item.management_id)
  assert.ok(secondPageIds.includes(fixture('sibling').session), 'sibling target session should be present on page two')
  await page.getByTestId('admin-manageable-sessions').getByRole('button', { name: 'Previous' }).click()
  await page.getByTestId('admin-manageable-sessions-table').waitFor()

  const firstRow = page.getByTestId('admin-manageable-sessions-table').locator('tbody tr').first()
  await firstRow.getByRole('button', { name: 'Revoke session' }).click()
  const modal = page.getByTestId('admin-confirm-access-dialog')
  await modal.waitFor()
  assert.ok(!(await modal.innerText()).includes(selectedId), 'confirmation must not expose the raw management selector')
  await modal.getByLabel('Local password').fill(owner.password)
  await modal.getByLabel('Authenticator code').fill(currentTotp(owner.totpSecret))
  const revokeResponsePromise = page.waitForResponse(result => new URL(result.url()).pathname.endsWith(`/sessions/${selectedId}/revoke`))
  await page.getByRole('button', { name: 'Confirm action' }).click()
  const revokeResponse = await revokeResponsePromise
  assert.equal(revokeResponse.status(), 200)
  const receipt = await revokeResponse.json()
  assert.equal(receipt.outcome, 'committed')
  await modal.getByText('The server confirmed that the action completed.').waitFor({ timeout: 30_000 })
  assert.equal(revokeRequests.length, 1)
  assert.ok(revokeRequests[0].url.endsWith(`/sessions/${selectedId}/revoke`), 'route must bind the exact returned selector')
  assert.equal(revokeRequests[0].referenceVersion, 2, 'session revocation must use the lifecycle-v2 reference')
  assert.equal(revokeRequests[0].targetEmail, target.email)
  assert.equal(revokeRequests[0].targetStatus, target.status)
  const operationEvidence = readOperationEvidence(receipt.operation_id, owner.id, owner.session, target.id, selectedId)
  assert.deepEqual(operationEvidence, {
    proof_count: 1,
    audit_count: 1,
    committed_count: 1,
  }, 'consumed proof, committed lifecycle and exact successful target audit should exist exactly once')

  const afterState = readSessionEvidence(target.id)
  const selectedAfter = afterState.find(row => row.id === selectedId)
  const siblingAfter = afterState.find(row => row.id === fixture('sibling').session)
  assert.ok(selectedAfter?.revoked, 'selected session must be revoked in PostgreSQL')
  assert.equal(selectedAfter.live_refresh, 0, 'selected refresh family must no longer have live tokens')
  assert.deepEqual(siblingAfter, siblingBefore, 'independent page-two session and its refresh family must remain unchanged')
  for (const row of beforeState) {
    if (row.id === selectedId) continue
    assert.deepEqual(afterState.find(candidate => candidate.id === row.id), row,
      'the operation must leave every other target session and refresh family unchanged')
  }
  await page.getByRole('button', { name: 'Close' }).click()

  const c04After = await getJson(ownerContext,
    `/api/bff/admin/users/${target.id}/sessions?limit=20&offset=0`)
  assert.equal(c04After.response.status(), 200)
  assert.deepEqual(Object.keys(c04After.body).sort(), Object.keys(c04Before.body).sort())
  assert.equal(c04After.body.items.length, 20)
  assert.ok(c04After.body.items.some(item => item.state === 'revoked'))
  assert.ok(c04After.body.items.every(item => !Object.hasOwn(item, 'management_id')))
  assert.ok(!c04After.text.includes(selectedId))
  await page.close()
})
