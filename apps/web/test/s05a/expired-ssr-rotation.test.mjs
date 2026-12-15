import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { test } from 'node:test'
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

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function check(condition, message) {
  assert.equal(condition, true, message)
}

function fixture(fixtures, label) {
  const value = fixtures?.[label]
  check(isRecord(value), `the ${label} fixture should exist`)
  check(typeof value.id === 'string' && value.id.length > 0, `the ${label} fixture should have an identity`)
  check(typeof value.access === 'string' && value.access.length > 0, `the ${label} fixture should have an access token`)
  check(typeof value.refresh === 'string' && value.refresh.length > 0, `the ${label} fixture should have a refresh token`)
  return value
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

function assertNoTokens(text, fixtures, testSecret, sealedCookies, rotatedTokens, message) {
  check(!text.includes(testSecret), `${message} must not contain the server secret`)
  for (const cookie of sealedCookies) {
    check(!text.includes(cookie), `${message} must not contain a sealed Auth.js session cookie`)
  }
  for (const current of Object.values(fixtures)) {
    if (!isRecord(current)) continue
    for (const token of [current.access, current.refresh]) {
      if (typeof token === 'string' && token.length > 0) {
        check(!text.includes(token), `${message} must not contain a backend token`)
      }
    }
  }
  for (const token of rotatedTokens) {
    check(!text.includes(token), `${message} must not contain a rotated backend token`)
  }
}

async function parseSetCookieEntries(response) {
  return (await response.headersArray())
    .filter(header => header.name.toLowerCase() === 'set-cookie')
    .flatMap(header => header.value.split(/, (?=[^;,=]+=[^;,]+)/))
    .map(value => {
      const pair = value.split(';', 1)[0] ?? ''
      const separator = pair.indexOf('=')
      return separator > 0
        ? { name: pair.slice(0, separator), value: pair.slice(separator + 1) }
        : null
    })
    .filter(entry => entry !== null)
}

function isSessionCookie(name) {
  return name === cookieName || name.startsWith(`${cookieName}.`)
}

function assertPrivateNoStore(response, message) {
  const value = response.headers()['cache-control'] ?? ''
  check(/private/i.test(value) && /no-store/i.test(value), `${message} should be private and no-store`)
}

async function readJson(context, path) {
  const response = await context.request.get(new URL(path, origin).href, { timeout: 20_000 })
  const text = await response.text()
  let body
  try {
    body = JSON.parse(text)
  } catch {
    body = null
  }
  return { response, body, text }
}

test('expired Admin SSR refresh rotates one coherent sealed cookie and hydrates without duplicate reads', {
  timeout: 60_000,
}, async (t) => {
  const fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  const expired = fixture(fixtures, 'expired')
  const testSecret = readFileSync(secretPath, 'utf8').trim()
  check(testSecret.length >= 48, 'the ephemeral server secret should have sufficient length')
  check(readFileSync(readyPath, 'utf8').trim() === 'ready', 'the Nuxt harness should have completed its cold startup')

  const browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
  const issuedCookies = new Set()
  const rotatedTokens = new Set()
  try {
    const context = await browser.newContext()
    try {
      const initialCookie = await encode({
        secret: testSecret,
        token: {
          user: { id: expired.id, email: 'expired@s05a.test' },
          tokens: { accessToken: expired.access, refreshToken: expired.refresh },
        },
        maxAge: 3600,
      })
      issuedCookies.add(initialCookie)
      await context.addCookies([{
        name: cookieName,
        value: initialCookie,
        url: origin,
        httpOnly: true,
        sameSite: 'Lax',
      }])
      const beforeCookie = (await context.cookies(origin)).find(cookie => cookie.name === cookieName)
      check(Boolean(beforeCookie), 'the browser context should hold the initial session cookie')

      const page = await context.newPage()
      const pageErrors = []
      const consoleErrors = []
      const hydrationWarnings = []
      const browserRequests = []
      const documentResponses = []
      page.on('pageerror', error => pageErrors.push(error.message))
      page.on('console', (message) => {
        if (message.type() === 'error') consoleErrors.push(message.text())
        if ((message.type() === 'warning' || message.type() === 'warn')
          && /hydration|hydrated|server rendered/i.test(message.text())) {
          hydrationWarnings.push(message.text())
        }
      })
      page.on('request', (request) => {
        const requestUrl = new URL(request.url())
        if (request.resourceType() === 'document' || requestUrl.pathname.startsWith('/api/bff/admin/')) {
          browserRequests.push({
            type: request.resourceType(),
            method: request.method(),
            path: requestUrl.pathname,
            isMainFrame: request.isNavigationRequest() && request.frame() === page.mainFrame(),
          })
        }
      })
      page.on('response', (documentResponse) => {
        if (documentResponse.request().resourceType() !== 'document') return
        const responseUrl = new URL(documentResponse.url())
        const request = documentResponse.request()
        const location = documentResponse.headers()['location']
        let locationPath = null
        let sameOrigin = null
        if (location) {
          const target = new URL(location, documentResponse.url())
          locationPath = target.pathname
          sameOrigin = target.origin === origin
        }
        documentResponses.push({
          path: responseUrl.pathname,
          status: documentResponse.status(),
          locationPath,
          sameOrigin,
          isMainFrame: request.isNavigationRequest() && request.frame() === page.mainFrame(),
        })
      })

      const start = countEvents().length
      const response = await page.goto(new URL('/admin/probe-first', origin).href, {
        waitUntil: 'domcontentloaded',
        timeout: 20_000,
      })
      check(Boolean(response), 'the administrative SSR navigation should receive a response')
      assert.equal(response.status(), 200, 'SSR should refresh the expired access token and admit the Admin page')
      assertPrivateNoStore(response, 'the refreshed administrative SSR document')
      const html = await response.text()
      check(html.includes(`data-id="${expired.id}"`), 'the SSR document should retain the authoritative Admin identity')
      assertNoTokens(html, fixtures, testSecret, issuedCookies, rotatedTokens, 'the refreshed SSR document and payload')

      const admitted = page.locator('#admitted[data-mounted="true"]')
      await admitted.waitFor({ timeout: 10_000 })
      check(await admitted.getAttribute('data-id') === expired.id, 'hydration should retain the refreshed Admin identity')
      check(pageErrors.length === 0, 'SSR refresh should not produce uncaught browser errors')
      check(consoleErrors.length === 0, 'SSR refresh should not produce browser console errors')
      check(hydrationWarnings.length === 0, 'SSR refresh should not produce hydration warnings')

      const documentRequests = browserRequests.filter(request =>
        request.type === 'document'
        && request.path === '/admin/probe-first'
        && request.isMainFrame,
      )
      const unexpectedMainFrameDocuments = browserRequests.filter(request =>
        request.type === 'document' && request.isMainFrame && request.path !== '/admin/probe-first',
      )
      t.diagnostic(`SSR document requests ${JSON.stringify(browserRequests.filter(request => request.type === 'document'))}`)
      t.diagnostic(`SSR document responses ${JSON.stringify(documentResponses)}`)
      check(documentRequests.length === 1, 'SSR refresh should make one protected main-frame request')
      check(unexpectedMainFrameDocuments.length === 0, 'SSR refresh should not trigger an unexpected main-frame document')
      check(!browserRequests.some(request => request.path.startsWith('/api/bff/admin/')),
        'hydration should not issue duplicate administrative browser reads')
      assert.deepEqual(countsAfter(start), { context: 1, users: 1 }, 'expired-token SSR should make one C01 and one C02 read')

      const setCookieEntries = await parseSetCookieEntries(response)
      const sessionCookieEntries = setCookieEntries.filter(entry => isSessionCookie(entry.name))
      const callbackCookieEntries = setCookieEntries.filter(entry => entry.name === 'next-auth.callback-url')
      const distinctCallbackValues = new Set(callbackCookieEntries.map(entry => entry.value))
      const decodedSessionCookies = await Promise.all(sessionCookieEntries.map(async (entry) => {
        try {
          return await decode({ token: entry.value, secret: testSecret })
        } catch {
          return null
        }
      }))
      check(sessionCookieEntries.length > 0, 'SSR should forward a sealed session cookie')
      check(callbackCookieEntries.length > 0, 'SSR should forward the callback URL cookie separately')
      check(distinctCallbackValues.size === 1, 'repeated callback URL cookies should carry one consistent value')
      check(new Set(setCookieEntries.map(entry => entry.name)).size >= 2,
        'SSR refresh should preserve multiple Auth.js Set-Cookie names')

      const tokenPairs = new Set()
      for (const payload of decodedSessionCookies) {
        check(isRecord(payload), 'every forwarded session cookie should decode')
        const user = isRecord(payload.user) ? payload.user : null
        const tokens = isRecord(payload.tokens) ? payload.tokens : null
        check(user?.id === expired.id, 'every forwarded session cookie should preserve the Admin profile')
        check(typeof tokens?.accessToken === 'string' && tokens.accessToken.length > 0,
          'every forwarded session cookie should have an access token')
        check(typeof tokens?.refreshToken === 'string' && tokens.refreshToken.length > 0,
          'every forwarded session cookie should have a refresh token')
        check(tokens.accessToken !== expired.access && tokens.refreshToken !== expired.refresh,
          'every forwarded cookie should contain the rotated token pair')
        rotatedTokens.add(tokens.accessToken)
        rotatedTokens.add(tokens.refreshToken)
        tokenPairs.add(JSON.stringify([tokens.accessToken, tokens.refreshToken]))
      }
      check(tokenPairs.size === 1, 'repeated session cookies should carry one consistent refreshed token pair')
      assertNoTokens(html, fixtures, testSecret, issuedCookies, rotatedTokens, 'the refreshed SSR document and payload')

      const afterCookie = (await context.cookies(origin)).find(cookie => cookie.name === cookieName)
      check(Boolean(afterCookie), 'the browser should retain a rotated Auth.js cookie')
      check(afterCookie.value !== beforeCookie.value, 'the Auth.js cookie should rotate after SSR refresh')
      issuedCookies.add(afterCookie.value)
      check(!html.includes(afterCookie.value), 'the rotated sealed cookie must not appear in HTML or payload')

      const refreshedContext = await readJson(context, '/api/bff/admin/context')
      assert.equal(refreshedContext.response.status(), 200, 'the rotated cookie should authorize a subsequent C01 read')
      check(isRecord(refreshedContext.body) && refreshedContext.body.actor_user_id === expired.id,
        'the subsequent C01 response should retain the refreshed Admin identity')
      assertPrivateNoStore(refreshedContext.response, 'the post-refresh C01 response')
      assertNoTokens(refreshedContext.text, fixtures, testSecret, issuedCookies, rotatedTokens,
        'the post-refresh C01 response')

      const publicSession = await readJson(context, '/api/auth/session')
      assert.equal(publicSession.response.status(), 200, 'the ordinary Auth.js session should remain available')
      check(isRecord(publicSession.body) && isRecord(publicSession.body.user)
        && publicSession.body.user.id === expired.id, 'the public session should retain the refreshed Admin profile')
      check(!Object.hasOwn(publicSession.body.user, 'accessToken')
        && !Object.hasOwn(publicSession.body.user, 'refreshToken'), 'the public session should omit backend tokens')
      assertNoTokens(publicSession.text, fixtures, testSecret, issuedCookies, rotatedTokens,
        'the ordinary Auth.js session response')

      console.log(`SSR refresh counts ${JSON.stringify({ session: sessionCookieEntries.length, callback: callbackCookieEntries.length, distinctNames: new Set(setCookieEntries.map(entry => entry.name)).size, tokenPairs: tokenPairs.size })}`)
      console.log(`SSR browser requests ${JSON.stringify(browserRequests)}; reads ${JSON.stringify(countsAfter(start))}`)
    } finally {
      await context.close()
    }
  } finally {
    await browser.close()
  }
})

test('a delayed SSR resource succeeds after refresh coordination grace has elapsed', { timeout: 90_000 }, async () => {
  const fixtures = JSON.parse(readFileSync(fixturesPath, 'utf8'))
  const delayed = fixture(fixtures, 'expired_delayed')
  const testSecret = readFileSync(secretPath, 'utf8').trim()
  check(readFileSync(readyPath, 'utf8').trim() === 'ready', 'the Nuxt harness should be fully ready before delayed SSR')
  const browser = await chromium.launch({ executablePath: '/usr/bin/chromium', headless: true })
  try {
    const context = await browser.newContext()
    try {
      const initialCookie = await encode({
        secret: testSecret,
        token: {
          user: { id: delayed.id, email: 'delayed@s05a.test' },
          tokens: { accessToken: delayed.access, refreshToken: delayed.refresh },
        },
        maxAge: 3600,
      })
      await context.addCookies([{
        name: cookieName,
        value: initialCookie,
        url: origin,
        httpOnly: true,
        sameSite: 'Lax',
      }])
      const before = (await context.cookies(origin)).find(cookie => cookie.name === cookieName)
      const start = countEvents().length
      const startedAt = Date.now()
      const response = await context.request.get(new URL('/admin/probe-delayed', origin).href, {
        timeout: 60_000,
      })
      const elapsed = Date.now() - startedAt
      assert.equal(response.status(), 200, 'the expired Admin should be admitted and render the delayed SSR resource')
      assert.ok(elapsed >= 2_000, 'the later SSR resource must begin after the two-second refresh grace')
      assertPrivateNoStore(response, 'the delayed refreshed SSR document')
      const html = await response.text()
      check(html.includes(`data-id="${delayed.id}"`), 'delayed SSR should retain the refreshed Admin identity')
      assertNoTokens(html, fixtures, testSecret, new Set([initialCookie]), new Set(),
        'the delayed SSR document and payload')
      assert.deepEqual(countsAfter(start), { context: 1, users: 1 },
        'delayed SSR should authorize once and load its resource once after grace')
      const after = (await context.cookies(origin)).find(cookie => cookie.name === cookieName)
      check(Boolean(before && after) && before.value !== after.value,
        'the delayed SSR response should preserve the refreshed sealed session cookie')
      const delayedPayload = await decode({ token: after.value, secret: testSecret })
      check(isRecord(delayedPayload), 'the delayed SSR cookie should decode as an Auth.js session')
      const delayedUser = isRecord(delayedPayload.user) ? delayedPayload.user : null
      const delayedTokens = isRecord(delayedPayload.tokens) ? delayedPayload.tokens : null
      check(delayedUser?.id === delayed.id, 'the delayed SSR cookie should retain the expected identity')
      check(typeof delayedTokens?.accessToken === 'string' && delayedTokens.accessToken.length > 0,
        'the delayed SSR cookie should contain a renewed access token')
      check(typeof delayedTokens?.refreshToken === 'string' && delayedTokens.refreshToken.length > 0,
        'the delayed SSR cookie should contain a renewed refresh token')
      check(delayedTokens.accessToken !== delayed.access && delayedTokens.refreshToken !== delayed.refresh,
        'the delayed SSR cookie should contain both rotated backend tokens')
      const rotatedTokens = new Set([delayedTokens.accessToken, delayedTokens.refreshToken])
      assertNoTokens(html, fixtures, testSecret, new Set([initialCookie, after.value]), rotatedTokens,
        'the delayed SSR document and payload')
      const refreshedContext = await readJson(context, '/api/bff/admin/context')
      assert.equal(refreshedContext.response.status(), 200,
        'a subsequent C01 read should accept the delayed SSR cookie and rotated token pair')
      check(isRecord(refreshedContext.body) && refreshedContext.body.actor_user_id === delayed.id,
        'the subsequent C01 read should preserve the expected identity')
      assertNoTokens(refreshedContext.text, fixtures, testSecret, new Set([initialCookie, after.value]), rotatedTokens,
        'the post-refresh delayed C01 response')
      const publicSession = await readJson(context, '/api/auth/session')
      assert.equal(publicSession.response.status(), 200,
        'the ordinary Auth.js session should remain available after delayed SSR refresh')
      check(isRecord(publicSession.body) && isRecord(publicSession.body.user)
        && publicSession.body.user.id === delayed.id,
      'the ordinary Auth.js session should retain the delayed Admin identity')
      check(!Object.hasOwn(publicSession.body.user, 'accessToken')
        && !Object.hasOwn(publicSession.body.user, 'refreshToken'),
      'the ordinary Auth.js session should omit backend tokens after delayed SSR refresh')
      assertNoTokens(publicSession.text, fixtures, testSecret, new Set([initialCookie, after.value]), rotatedTokens,
        'the ordinary Auth.js session response after delayed SSR refresh')
    } finally {
      await context.close()
    }
  } finally {
    await browser.close()
  }
})
