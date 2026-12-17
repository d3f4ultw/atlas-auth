import assert from 'node:assert/strict'
import { connect } from 'node:net'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { after, before, test } from 'node:test'
import nextAuthJwt from 'next-auth/jwt'
import { chromium } from '@playwright/test'

const { decode, encode } = nextAuthJwt
const origin = 'http://127.0.0.1:38761'
const webRoot = process.cwd()
const repositoryRoot = resolve(webRoot, '../..')
const privateRoot = resolve(repositoryRoot, '.git')
const fixturesPath = resolve(privateRoot, 's05a-fixtures.json')
const secretPath = resolve(privateRoot, 's05a-test-key')
const countPath = resolve(privateRoot, 's05a-read-counts.log')
const readyPath = resolve(privateRoot, 's05a-ready')
const cookieName = 'next-auth.session-token'

const routes = [
  {
    name: 'C01 context', path: '/api/bff/admin/context', validFixture: 'expired_h01_01',
    mismatchFixture: 'expired_h01_02', trackedReads: { context: 1, users: 0 },
  },
  {
    name: 'C02 users', path: '/api/bff/admin/users?limit=10&offset=0', validFixture: 'expired_h01_03',
    mismatchFixture: 'expired_h01_04', trackedReads: { context: 0, users: 1 },
  },
  {
    name: 'C03 user detail', path: null, validFixture: 'expired_h01_05',
    mismatchFixture: 'expired_h01_06', trackedReads: { context: 0, users: 0 },
  },
  {
    name: 'C04 sessions', path: null, validFixture: 'expired_h01_07',
    mismatchFixture: 'expired_h01_08', trackedReads: { context: 0, users: 0 },
  },
  {
    name: 'C05 audit', path: '/api/bff/admin/audit?limit=5&offset=0', validFixture: 'expired_h01_09',
    mismatchFixture: 'expired_h01_10', trackedReads: { context: 0, users: 0 },
  },
]

let fixtures
let testSecret
let browser
const issuedCookieValues = new Set()
const renewedTokens = new Set()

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

function routePath(route) {
  const targetId = fixture('user').id
  if (route.name === 'C03 user detail') return `/api/bff/admin/users/${targetId}`
  if (route.name === 'C04 sessions') return `/api/bff/admin/users/${targetId}/sessions?limit=10&offset=0`
  return route.path
}

function countEvents() {
  return readFileSync(countPath, 'utf8').split('\n').filter(Boolean)
}

function countsAfter(start) {
  const counts = { context: 0, users: 0 }
  for (const name of countEvents().slice(start)) {
    if (Object.hasOwn(counts, name)) counts[name]++
  }
  return counts
}

function assertNoTokens(text, message) {
  for (const value of renewedTokens) {
    check(!text.includes(value), `${message} must not contain a renewed backend token`)
  }
  check(!text.includes(testSecret), `${message} must not contain the server secret`)
  for (const value of issuedCookieValues) {
    check(!text.includes(value), `${message} must not contain a sealed Auth.js session cookie`)
  }
  for (const current of Object.values(fixtures ?? {})) {
    if (!isRecord(current)) continue
    for (const sensitive of [current.access, current.refresh]) {
      if (typeof sensitive === 'string' && sensitive.length > 0) {
        check(!text.includes(sensitive), `${message} must not contain a backend token`)
      }
    }
  }
}

async function makeCookie(tokenLabel, profileLabel) {
  const tokenActor = fixture(tokenLabel)
  const profile = fixture(profileLabel)
  const value = await encode({
    secret: testSecret,
    token: {
      user: { id: profile.id, email: `${profileLabel}@s05a.test` },
      tokens: { accessToken: tokenActor.access, refreshToken: tokenActor.refresh },
    },
    maxAge: 3600,
  })
  issuedCookieValues.add(value)
  return value
}

async function makeContext(tokenLabel, profileLabel) {
  const context = await browser.newContext()
  await context.addCookies([{
    name: cookieName,
    value: await makeCookie(tokenLabel, profileLabel),
    url: origin,
    httpOnly: true,
    sameSite: 'Lax',
  }])
  return context
}

function setCookieEntries(response) {
  return response.headersArray()
    .filter(header => header.name.toLowerCase() === 'set-cookie')
    .flatMap(header => header.value.split(/, (?=[^;,=]+=[^;,]+)/))
    .map(value => {
      const [pair = '', ...attributes] = value.split(';')
      const separator = pair.indexOf('=')
      if (separator <= 0) return null
      return { name: pair.slice(0, separator), value: pair.slice(separator + 1), attributes }
    })
    .filter(entry => entry !== null)
}

function isSessionCookie(name) {
  return name === cookieName || (name.startsWith(`${cookieName}.`) && /^\d+$/.test(name.slice(cookieName.length + 1)))
}

function assertPrivateNoStore(response, message) {
  const value = response.headers()['cache-control'] ?? ''
  check(/private/i.test(value) && /no-store/i.test(value), `${message} should be private and no-store`)
}

function assertDto(route, body) {
  check(isRecord(body), `${route.name} should return a DTO object`)
  if (route.name === 'C01 context') {
    assert.deepEqual(Object.keys(body).sort(), [
      'actor_user_id', 'assigned_role', 'effective_role', 'account_eligible', 'session_assurance',
      'capabilities', 'available_operations',
    ].sort(), 'C01 should return only the administrative context contract')
    check(body.actor_user_id === fixture(route.validFixture).id, 'C01 should identify the authoritative Admin token actor')
    check(body.effective_role === 'admin', 'C01 should return the Admin role')
    check(Array.isArray(body.capabilities) && Array.isArray(body.available_operations),
      'C01 should return its administrative capability contract')
    return
  }
  if (route.name === 'C02 users') {
    assert.deepEqual(Object.keys(body).sort(), ['items', 'total', 'limit', 'offset'].sort(),
      'C02 should return only the user-list contract')
    check(Array.isArray(body.items), 'C02 should return a user array')
    return
  }
  if (route.name === 'C03 user detail') {
    assert.deepEqual(Object.keys(body).sort(), [
      'user_id', 'email', 'assigned_role', 'status', 'email_verified', 'available_actions',
    ].sort(), 'C03 should return only the account-detail contract')
    check(body.user_id === fixture('user').id, 'C03 should return the requested account')
    check(Array.isArray(body.available_actions), 'C03 should return the available action contract')
    return
  }
  assert.deepEqual(Object.keys(body).sort(), ['items', 'limit', 'offset', 'has_more'].sort(),
    `${route.name} should return only its paged read contract`)
  check(Array.isArray(body.items), `${route.name} should return a DTO array`)
}

async function readJson(context, path) {
  const response = await context.request.get(new URL(path, origin).href, { timeout: 30_000 })
  const text = await response.text()
  let body = null
  try {
    body = JSON.parse(text)
  } catch {
    // The caller reports an unexpected response representation
  }
  return { response, body, text }
}

async function waitForListener() {
  const deadline = Date.now() + 60_000
  while (Date.now() < deadline) {
    try {
      await new Promise((resolveConnection, rejectConnection) => {
        const socket = connect({ host: '127.0.0.1', port: 38761 })
        socket.once('connect', () => {
          socket.end()
          resolveConnection()
        })
        socket.once('error', rejectConnection)
      })
      return
    } catch {
      await new Promise(resolveDelay => setTimeout(resolveDelay, 250))
    }
  }
  throw new Error('The isolated Nuxt harness did not listen on 38761')
}

async function waitForReadyMarker() {
  const deadline = Date.now() + 120_000
  while (Date.now() < deadline) {
    try {
      if (readFileSync(readyPath, 'utf8') === 'ready\n') return
    } catch {
      // Nuxt is still building before it marks the Vite server and client ready
    }
    await new Promise(resolveDelay => setTimeout(resolveDelay, 100))
  }
  throw new Error('The isolated Nuxt and Vite harness did not become ready')
}

function cookieValueFromJar(cookies) {
  const sessionCookies = cookies.filter(cookie => isSessionCookie(cookie.name))
  const base = sessionCookies.find(cookie => cookie.name === cookieName)
  if (base) return base.value
  const chunks = sessionCookies.sort((left, right) =>
    Number(left.name.slice(cookieName.length + 1)) - Number(right.name.slice(cookieName.length + 1)))
  return chunks.map(cookie => cookie.value).join('')
}

async function currentSessionPayload(context) {
  const cookies = await context.cookies(origin)
  for (const cookie of cookies.filter(cookie => isSessionCookie(cookie.name))) issuedCookieValues.add(cookie.value)
  const token = cookieValueFromJar(cookies)
  issuedCookieValues.add(token)
  let payload = null
  try {
    payload = await decode({ token, secret: testSecret })
  } catch {
    // The caller reports that the rotated cookie did not decode
  }
  return payload
}

async function expectPublicSession(context, expectedId) {
  const result = await readJson(context, '/api/auth/session')
  assert.equal(result.response.status(), 200, 'the ordinary Auth.js session route should remain available')
  check(isRecord(result.body) && isRecord(result.body.user), 'the ordinary session should expose its public profile')
  check(result.body.user.id === expectedId, 'the public session should retain its sealed identity')
  check(!Object.hasOwn(result.body.user, 'accessToken') && !Object.hasOwn(result.body.user, 'refreshToken'),
    'the public session should omit backend tokens')
  assertNoTokens(result.text, 'the ordinary session response')
}

async function expectUnauthenticated(context, message) {
  const session = await readJson(context, '/api/auth/session')
  assert.equal(session.response.status(), 200, `${message} should leave the ordinary session endpoint available`)
  check(isRecord(session.body) && !Object.hasOwn(session.body, 'user'), `${message} should clear the public session`)
  assertNoTokens(session.text, `${message} ordinary session response`)

  const authMe = await readJson(context, '/api/bff/auth/me')
  assert.equal(authMe.response.status(), 200, `${message} should leave the ordinary BFF identity endpoint available`)
  check(isRecord(authMe.body) && authMe.body.authenticated === false, `${message} should be unauthenticated at the BFF`)
  assertNoTokens(authMe.text, `${message} unauthenticated BFF response`)
}

before(async () => {
  check(resolve(webRoot, 'test/s05a').startsWith(resolve(repositoryRoot, 'apps/web')),
    'the test must run from apps/web')
  fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  for (const route of routes) {
    fixture(route.validFixture)
    fixture(route.mismatchFixture)
    check(fixture(route.validFixture).id === fixture('admin').id,
      `${route.name} valid refresh fixture should belong to the Admin actor`)
    check(fixture(route.mismatchFixture).id === fixture('admin').id,
      `${route.name} mismatched refresh fixture should belong to the Admin actor`)
  }
  fixture('user')
  testSecret = readFileSync(secretPath, 'utf8').trim()
  check(testSecret.length >= 48, 'the ephemeral server secret should have sufficient length')
  countEvents()
  await waitForReadyMarker()
  await waitForListener()
  browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
})

after(async () => {
  await browser?.close()
})

test('expired Admin refresh binds every C01-C05 read to the server token identity', { timeout: 300_000 }, async (t) => {
  await t.test('freshly rotated Admin tokens remain usable on every read contract', async (t) => {
    for (const route of routes) {
      await t.test(route.name, async () => {
        const current = fixture(route.validFixture)
        const context = await makeContext(route.validFixture, 'admin')
        try {
          const beforeToken = cookieValueFromJar(await context.cookies(origin))
          const start = countEvents().length
          const result = await readJson(context, routePath(route))
          assert.equal(result.response.status(), 200, `${route.name} should refresh and accept the matching Admin identity`)
          assertPrivateNoStore(result.response, `${route.name} refreshed response`)
          assertDto(route, result.body)
          assertNoTokens(result.text, `${route.name} refreshed DTO`)
          assert.deepEqual(countsAfter(start), route.trackedReads,
            `${route.name} should perform only the route-local tracked reads after refresh`)

          const cookieNames = setCookieEntries(result.response).map(entry => entry.name)
          check(cookieNames.some(isSessionCookie), `${route.name} refresh should issue a rotated Auth.js session cookie`)
          const rotatedToken = cookieValueFromJar(await context.cookies(origin))
          check(rotatedToken.length > 0 && rotatedToken !== beforeToken,
            `${route.name} refresh should replace the sealed session cookie in the browser context`)
          issuedCookieValues.add(rotatedToken)
          check(!result.text.includes(rotatedToken), `${route.name} should not serialize the rotated cookie`)

          const payload = await currentSessionPayload(context)
          check(isRecord(payload) && isRecord(payload.user) && isRecord(payload.tokens),
            `${route.name} rotated cookie should decode to the Auth.js session shape`)
          check(payload.user.id === current.id, `${route.name} rotation should preserve the backend Admin identity`)
          check(typeof payload.tokens.accessToken === 'string' && payload.tokens.accessToken !== current.access,
            `${route.name} should rotate its expired access token`)
          check(typeof payload.tokens.refreshToken === 'string' && payload.tokens.refreshToken !== current.refresh,
            `${route.name} should rotate its one-use refresh token`)
          renewedTokens.add(payload.tokens.accessToken)
          renewedTokens.add(payload.tokens.refreshToken)
          assertNoTokens(result.text, `${route.name} first DTO`)
          await expectPublicSession(context, current.id)

          const repeated = await readJson(context, routePath(route))
          assert.equal(repeated.response.status(), 200,
            `${route.name} should accept the newly sealed token pair on a subsequent request`)
          assertDto(route, repeated.body)
          assertNoTokens(repeated.text, `${route.name} repeated DTO`)
        } finally {
          await context.close()
        }
      })
    }
  })

  await t.test('expired Admin tokens paired with a different sealed profile fail closed on every route', async (t) => {
    for (const route of routes) {
      await t.test(route.name, async () => {
        const current = fixture(route.mismatchFixture)
        check(current.id !== fixture('user').id, `${route.name} mismatch should use distinct server and sealed identities`)
        const expiry = JSON.parse(Buffer.from(current.access.split('.')[1], 'base64url').toString()).exp
        check(Number.isFinite(expiry) && expiry < Date.now() / 1000 - 60,
          `${route.name} mismatch access must be expired beyond validation leeway`)
        const context = await makeContext(route.mismatchFixture, 'user')
        try {
          const result = await readJson(context, routePath(route))
          assert.equal(result.response.status(), 401, `${route.name} refresh must reject the mismatched profile`)
          assertPrivateNoStore(result.response, `${route.name} mismatch response`)
          check(isRecord(result.body) && result.body.statusMessage === 'SESSION_REVOKED',
            `${route.name} mismatch should use the confirmed session-loss contract`)
          check(!Object.hasOwn(result.body, 'actor_user_id') && !Object.hasOwn(result.body, 'items'),
            `${route.name} mismatch should not return a protected DTO`)
          assertNoTokens(result.text, `${route.name} mismatch response`)

          const cookieEntries = setCookieEntries(result.response).filter(entry => isSessionCookie(entry.name))
          check(cookieEntries.length > 0, `${route.name} mismatch should issue session-cookie deletion`)
          check(cookieEntries.every(entry => entry.attributes.some(attribute => /max-age=0/i.test(attribute))),
            `${route.name} mismatch should delete rather than rotate the sealed session`)
          check(!(await context.cookies(origin)).some(cookie => isSessionCookie(cookie.name)),
            `${route.name} mismatch should clear the browser's Auth.js session cookie`)
          await expectUnauthenticated(context, `${route.name} mismatched refresh`)
        } finally {
          await context.close()
        }
      })
    }
  })
})
