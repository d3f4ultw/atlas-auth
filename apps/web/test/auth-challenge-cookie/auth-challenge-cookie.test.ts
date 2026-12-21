import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hasValidChallengeCookieConfiguration, resolveAuthChallengeCookieName } from '../../server/utils/auth-challenge-cookie'
import {
  extractFunctionBody,
  makeFakeEvent,
  readWebSource,
  transpileTs,
  type FakeH3Event,
} from '../logout-session-sync/helpers'

interface CookieOptions {
  readonly httpOnly?: boolean
  readonly sameSite?: string
  readonly secure?: boolean
  readonly path?: string
  readonly maxAge?: number
}

interface CookieOwnerHarness {
  readonly event: FakeH3Event
  readonly setCalls: Array<{ name: string; value: string; options: CookieOptions }>
  readonly getCalls: string[]
  readonly deleteCalls: Array<{ name: string; options: CookieOptions }>
  readonly setChallengeCookie: (event: FakeH3Event, token: string) => void
  readonly getChallengeCookie: (event: FakeH3Event) => string | undefined
  readonly clearChallengeCookie: (event: FakeH3Event) => void
}

function evaluateFunction<T>(
  source: string,
  marker: string,
  scope: Readonly<Record<string, unknown>>,
): T {
  const snippet = transpileTs(extractFunctionBody(source, marker))
  const keys = Object.keys(scope)
  const values = keys.map(key => scope[key])
  const expression = snippet.trim().replace(/;$/, '')
  const factory = new Function(...keys, 'return (' + expression + ')') as (...args: unknown[]) => unknown
  return factory(...values) as T
}

function parseCookie(event: FakeH3Event, name: string): string | undefined {
  const header = event.node.req.headers.cookie
  if (!header) return undefined

  for (const pair of header.split(';')) {
    const separator = pair.indexOf('=')
    if (separator < 0) continue
    if (pair.slice(0, separator).trim() === name) {
      return pair.slice(separator + 1).trim()
    }
  }

  return undefined
}

function buildCookieOwnerHarness(configuredName: unknown): CookieOwnerHarness {
  const source = readWebSource('server/utils/authserver.ts')
  const event = makeFakeEvent()
  const setCalls: CookieOwnerHarness['setCalls'] = []
  const getCalls: string[] = []
  const deleteCalls: CookieOwnerHarness['deleteCalls'] = []

  const getChallengeCookieName = (): string => {
    const name = resolveAuthChallengeCookieName(configuredName)
    if (!name) throw new Error('invalid challenge cookie configuration')
    return name
  }

  const scope = {
    getChallengeCookieName,
    setCookie: (
      _target: FakeH3Event,
      name: string,
      value: string,
      options: CookieOptions,
    ) => {
      setCalls.push({ name, value, options })
    },
    getCookie: (target: FakeH3Event, name: string) => {
      getCalls.push(name)
      return parseCookie(target, name)
    },
    deleteCookie: (_target: FakeH3Event, name: string, options: CookieOptions) => {
      deleteCalls.push({ name, options })
    },
  }

  return {
    event,
    setCalls,
    getCalls,
    deleteCalls,
    setChallengeCookie: evaluateFunction<CookieOwnerHarness['setChallengeCookie']>(
      source,
      'function setChallengeCookie(event',
      scope,
    ),
    getChallengeCookie: evaluateFunction<CookieOwnerHarness['getChallengeCookie']>(
      source,
      'function getChallengeCookie(event',
      scope,
    ),
    clearChallengeCookie: evaluateFunction<CookieOwnerHarness['clearChallengeCookie']>(
      source,
      'function clearChallengeCookie(event',
      scope,
    ),
  }
}

test('resolver accepts valid HTTP cookie token names without normalization', () => {
  for (const name of [
    'advanced-auth.challenge-token',
    'new-product.challenge-token',
    '__Secure-new_product+challenge',
    'challenge~v2',
  ]) {
    assert.equal(resolveAuthChallengeCookieName(name), name)
  }
})

test('resolver rejects unsafe, malformed, non-ASCII, and oversized names', () => {
  const invalidValues: unknown[] = [
    undefined,
    null,
    '',
    ' ',
    ' challenge',
    'challenge ',
    'challenge name',
    'challenge\tname',
    'challenge;name',
    'challenge,name',
    'challenge=name',
    'challenge/name',
    'challenge\\name',
    'challenge\r\nSet-Cookie:evil=1',
    'challenge\u0000name',
    'chállenge',
    'a'.repeat(257),
  ]

  for (const value of invalidValues) {
    assert.equal(resolveAuthChallengeCookieName(value), undefined, String(value))
  }
})

test('Nuxt declares the challenge cookie name only in server runtime config', () => {
  const nuxtSource = readWebSource('nuxt.config.ts')
  const runtimeConfigSource = nuxtSource.slice(
    nuxtSource.indexOf('runtimeConfig:'),
    nuxtSource.indexOf('routeRules:'),
  )

  assert.match(runtimeConfigSource, /authChallengeCookieName:\s*''/)
  assert.doesNotMatch(runtimeConfigSource, /authChallengeCookieName:\s*['"]advanced-auth\.challenge-token['"]/)
  assert.doesNotMatch(
    runtimeConfigSource,
    /public:\s*\{[\s\S]*authChallengeCookieName/,
  )
})

test('authserver has no fixed challenge-cookie literal and resolves runtime config per request', () => {
  const source = readWebSource('server/utils/authserver.ts')

  assert.doesNotMatch(source, /advanced-auth\.challenge-token/)
  assert.match(source, /useRuntimeConfig\(event\)\.authChallengeCookieName/)
  assert.match(source, /resolveAuthChallengeCookieName/)

  for (const marker of [
    'function setChallengeCookie(event',
    'function getChallengeCookie(event',
    'function clearChallengeCookie(event',
  ]) {
    assert.match(
      extractFunctionBody(source, marker),
      /getChallengeCookieName\(event\)/,
      marker,
    )
  }
})

test('challenge and registration flows retain their respective server cookie owners', () => {
  const expectations: ReadonlyArray<readonly [string, readonly string[]]> = [
    ['server/api/bff/auth/login.post.ts', ['setChallengeCookie']],
    ['server/api/bff/auth/register.post.ts', ['setRegistrationContinuationCookie']],
    ['server/api/bff/auth/oauth/google/callback.get.ts', ['setChallengeCookie']],
    ['server/api/bff/auth/challenge/index.get.ts', ['getChallengeCookie']],
    ['server/plugins/challenge-status.ts', ['getChallengeCookie']],
    ['server/api/bff/auth/email-verification/challenge-resend.post.ts', ['getChallengeCookie', 'clearChallengeCookie']],
    ['server/api/bff/auth/email-verification/challenge-verify.post.ts', ['getChallengeCookie', 'clearChallengeCookie']],
    ['server/api/bff/auth/2fa/challenge.post.ts', ['getChallengeCookie', 'clearChallengeCookie']],
  ]

  for (const [file, functions] of expectations) {
    const source = readWebSource(file)
    for (const name of functions) {
      assert.match(source, new RegExp(name + '\\('), file + ': ' + name)
    }
    assert.doesNotMatch(source, /\b(?:setCookie|getCookie|deleteCookie)\s*\(/, file)
  }
})

test('owner uses a custom namespace for set, read, and delete with unchanged options', () => {
  const cookieName = 'new-product.challenge-token'
  const harness = buildCookieOwnerHarness(cookieName)

  harness.setChallengeCookie(harness.event, 'challenge-token')
  assert.deepEqual(harness.setCalls, [{
    name: cookieName,
    value: 'challenge-token',
    options: {
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
      path: '/',
      maxAge: 900,
    },
  }])

  harness.event.node.req.headers.cookie = cookieName + '=challenge-token'
  assert.equal(harness.getChallengeCookie(harness.event), 'challenge-token')
  assert.deepEqual(harness.getCalls, [cookieName])

  harness.clearChallengeCookie(harness.event)
  assert.deepEqual(harness.deleteCalls, [{
    name: cookieName,
    options: {
      path: '/',
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
    },
  }])
})

test('owner ignores the old namespace after configuration changes', () => {
  const harness = buildCookieOwnerHarness('new-product.challenge-token')
  harness.event.node.req.headers.cookie = 'advanced-auth.challenge-token=old-token'

  assert.equal(harness.getChallengeCookie(harness.event), undefined)
  assert.deepEqual(harness.getCalls, ['new-product.challenge-token'])
})

test('invalid configuration fails before any cookie operation', () => {
  const harness = buildCookieOwnerHarness('bad name')

  assert.throws(
    () => harness.setChallengeCookie(harness.event, 'challenge-token'),
    /invalid challenge cookie configuration/,
  )
  assert.throws(
    () => harness.getChallengeCookie(harness.event),
    /invalid challenge cookie configuration/,
  )
  assert.throws(
    () => harness.clearChallengeCookie(harness.event),
    /invalid challenge cookie configuration/,
  )

  assert.deepEqual(harness.setCalls, [])
  assert.deepEqual(harness.getCalls, [])
  assert.deepEqual(harness.deleteCalls, [])
})

test('challenge readiness validates both configured namespaces and the longest derived name', () => {
  assert.equal(hasValidChallengeCookieConfiguration('challenge', 'sensitive'), true)
  assert.equal(hasValidChallengeCookieConfiguration(undefined, 'sensitive'), false)
  assert.equal(hasValidChallengeCookieConfiguration('challenge', undefined), false)
  assert.equal(hasValidChallengeCookieConfiguration('bad name', 'sensitive'), false)
  assert.equal(hasValidChallengeCookieConfiguration('challenge', 'bad;name'), false)
  assert.equal(hasValidChallengeCookieConfiguration('challenge', 'a'.repeat(237)), true)
  assert.equal(hasValidChallengeCookieConfiguration('challenge', 'a'.repeat(238)), false)
})
