import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const cookieName = 'next-auth.session-token'
const epochStage = process.env.S05A_EPOCH_STAGE

const readCases = [
  { name: 'C01 context', path: '/api/bff/admin/context' },
  { name: 'C02 users', path: '/api/bff/admin/users?limit=10&offset=0' },
  { name: 'C03 user detail', path: null },
  { name: 'C04 sessions', path: null },
  { name: 'C05 audit', path: '/api/bff/admin/audit?limit=5&offset=0' },
]

let fixtures
let testSecret
let browser
const issuedCookieValues = new Set()

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function check(condition, message) {
  assert.equal(condition, true, message)
}

function fixture(label) {
  const value = fixtures?.[label]
  check(isRecord(value), `the ${label} fixture should exist`)
  check(typeof value.id === 'string' && value.id.length > 0, `the ${label} fixture should have an identity`)
  check(typeof value.access === 'string' && value.access.length > 0, `the ${label} fixture should have an access token`)
  check(typeof value.refresh === 'string' && value.refresh.length > 0, `the ${label} fixture should have a refresh token`)
  check(Object.hasOwn(value, 'session'), `the ${label} fixture should include its backend session identifier`)
  return value
}

function routePath(name) {
  const userId = fixture('user').id
  if (name === 'C03 user detail') return `/api/bff/admin/users/${userId}`
  if (name === 'C04 sessions') return `/api/bff/admin/users/${userId}/sessions?limit=10&offset=0`
  return readCases.find(route => route.name === name)?.path ?? ''
}

function assertNoTokens(text, message) {
  check(!text.includes(testSecret), `${message} must not contain the server secret`)
  for (const value of issuedCookieValues) {
    check(!text.includes(value), `${message} must not contain a sealed Auth.js session cookie`)
  }
  for (const label of ['admin', 'support', 'user', 'expired']) {
    const current = fixtures[label]
    if (typeof current.access === 'string' && current.access.length > 0) {
      check(!text.includes(current.access), `${message} must not contain an access token`)
    }
    if (typeof current.refresh === 'string' && current.refresh.length > 0) {
      check(!text.includes(current.refresh), `${message} must not contain a refresh token`)
    }
  }
}

async function makeContext() {
  const support = fixture('support')
  const value = await encode({
    secret: testSecret,
    token: {
      user: { id: support.id, email: 'support@s05a.test' },
      tokens: { accessToken: support.access, refreshToken: support.refresh },
    },
    maxAge: 3600,
  })
  issuedCookieValues.add(value)
  const context = await browser.newContext()
  await context.addCookies([{
    name: cookieName,
    value,
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

async function readJson(context, path) {
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  let body = null
  try {
    body = JSON.parse(text)
  } catch {
    // The assertion reports an unexpected response representation
  }
  return { response, body, text }
}

function hasSessionCookieDeletion(response) {
  return response.headersArray().some(header => {
    if (header.name.toLowerCase() !== 'set-cookie') return false
    const pair = header.value.split(';', 1)[0] ?? ''
    const name = pair.split('=', 1)[0]
    const value = pair.slice(name.length + 1)
    return (name === cookieName || name.startsWith(`${cookieName}.`)) && value === ''
  })
}

async function expectSessionIdentity(context, expectedId) {
  const result = await readJson(context, '/api/auth/session')
  assert.equal(result.response.status(), 200, 'the ordinary Auth.js session should remain available')
  check(isRecord(result.body) && isRecord(result.body.user), 'the ordinary session should retain its public user projection')
  assert.equal(result.body.user.id, expectedId, 'the ordinary Auth.js identity should remain unchanged')
  check(!Object.hasOwn(result.body.user, 'accessToken'), 'the ordinary session should omit access tokens')
  check(!Object.hasOwn(result.body.user, 'refreshToken'), 'the ordinary session should omit refresh tokens')
  assertNoTokens(result.text, 'the ordinary Auth.js session response')
}

before(async () => {
  check(resolve(webRoot, 'test/s05a').startsWith(resolve(repositoryRoot, 'apps/web')), 'the test must run from apps/web')
  check(epochStage === 'before' || epochStage === 'after', 'set S05A_EPOCH_STAGE to before or after the scoped epoch increment')
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  for (const label of ['admin', 'support', 'user', 'expired']) fixture(label)
  testSecret = readFileSync(secretPath, 'utf8').trim()
  check(testSecret.length >= 48, 'the ephemeral server secret should have sufficient length')
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test(`Support administrative access at ${epochStage} the epoch increment`, { timeout: 180_000 }, async (t) => {
  const supportId = fixture('support').id

  await t.test('ordinary authenticated identity remains live after the epoch increment', async () => {
    const context = await makeContext()
    try {
      const authMe = await readJson(context, '/api/bff/auth/me')
      assert.equal(authMe.response.status(), 200, 'the ordinary AuthServer identity should remain authenticated')
      check(isRecord(authMe.body) && isRecord(authMe.body.user), 'the ordinary auth/me response should retain the support profile')
      assert.equal(authMe.body.user.id, supportId, 'auth/me should remain bound to the same support identity')
      assertNoTokens(authMe.text, 'the ordinary auth/me response')
      await expectSessionIdentity(context, supportId)
    } finally {
      await context.close()
    }
  })

  await t.test('C01-C05 preserve the policy distinction in separate cookie contexts', async (t) => {
    for (const route of readCases.map(value => ({ ...value, path: routePath(value.name) }))) {
      await t.test(route.name, async () => {
        const context = await makeContext()
        try {
          const result = await readJson(context, route.path)
          const audit = route.name === 'C05 audit'
          const expectedStatus = audit ? 403 : (epochStage === 'before' ? 200 : 403)
          const expectedMessage = audit
            ? 'ADMIN_FORBIDDEN'
            : (epochStage === 'before' ? undefined : 'ADMIN_ASSURANCE_REQUIRED')
          assert.equal(result.response.status(), expectedStatus,
            `${route.name} should have the expected Support result ${epochStage} the epoch increment`)
          if (expectedMessage) {
            check(isRecord(result.body), `${route.name} should use the administrative JSON error contract`)
            assert.equal(result.body.statusMessage, expectedMessage, `${route.name} should preserve its distinct denial reason`)
          } else {
            check(isRecord(result.body), `${route.name} should return its successful JSON DTO`)
          }
          check(!hasSessionCookieDeletion(result.response), `${route.name} should not delete the active ordinary session cookie`)
          assertNoTokens(result.text, `${route.name} response at the ${epochStage} epoch stage`)
        } finally {
          await context.close()
        }
      })
    }
  })

  await t.test('direct SSR reflects the epoch stage without clearing the session', async () => {
    const context = await makeContext()
    try {
      const response = await context.request.get(new URL('/admin/probe-first', origin).href, { timeout: 60_000 })
      const expectedStatus = epochStage === 'before' ? 200 : 403
      assert.equal(response.status(), expectedStatus, 'SSR should reflect whether Support assurance is current')
      check(!hasSessionCookieDeletion(response), 'SSR assurance denial should not delete the active ordinary session cookie')
      const html = await response.text()
      if (epochStage === 'before') {
        check(html.includes(`data-actor="${supportId}"`), 'pre-increment SSR should render the support actor')
        check(html.includes('id="admitted"'), 'pre-increment SSR should admit the support page')
      } else {
        check(!html.includes('id="admitted"'), 'post-increment SSR should withhold protected administrative content')
      }
      assertNoTokens(html, 'the denied SSR document')
      await expectSessionIdentity(context, supportId)
    } finally {
      await context.close()
    }
  })
})
