import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { test } from 'node:test'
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
  readonly domain?: string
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
    if (separator >= 0 && pair.slice(0, separator).trim() === name) {
      return pair.slice(separator + 1).trim()
    }
  }

  return undefined
}

function buildOwnerHarness(config: { readonly appEnv: string; readonly webUrl: string }) {
  const source = readWebSource('server/utils/oauth-browser-proof.ts')
  const event = makeFakeEvent()
  const setCalls: Array<{ name: string; value: string; options: CookieOptions }> = []
  const getCalls: string[] = []
  const deleteCalls: Array<{ name: string; options: CookieOptions }> = []
  const useRuntimeConfig = () => ({ appEnv: config.appEnv, public: { webUrl: config.webUrl } })
  const createError = (options: { statusCode: number; statusMessage: string }) =>
    Object.assign(new Error(options.statusMessage), options)

  const secureCookieForRequest = evaluateFunction<(target: FakeH3Event) => boolean>(
    source,
    'function secureCookieForRequest(event',
    { useRuntimeConfig, createError },
  )
  const secureCookieForDeletion = evaluateFunction<(target: FakeH3Event) => boolean>(
    source,
    'function secureCookieForDeletion(event',
    { useRuntimeConfig, secureCookieForRequest },
  )
  const commonScope = {
    OAUTH_BROWSER_PROOF_COOKIE_NAME: 'advanced-auth.oauth-browser-proof',
    OAUTH_BROWSER_PROOF_COOKIE_PATH: '/api/bff/auth/oauth/google',
    OAUTH_BROWSER_PROOF_MAX_AGE: 600,
    secureCookieForRequest,
    secureCookieForDeletion,
  }
  const setOAuthBrowserProofCookie = evaluateFunction<
    (target: FakeH3Event, proof: string) => void
  >(source, 'function setOAuthBrowserProofCookie(event', {
    ...commonScope,
    setCookie: (_target: FakeH3Event, name: string, value: string, options: CookieOptions) => {
      setCalls.push({ name, value, options })
    },
  })
  const getOAuthBrowserProofCookie = evaluateFunction<
    (target: FakeH3Event) => string | undefined
  >(source, 'function getOAuthBrowserProofCookie(event', {
    OAUTH_BROWSER_PROOF_COOKIE_NAME: commonScope.OAUTH_BROWSER_PROOF_COOKIE_NAME,
    getCookie: (target: FakeH3Event, name: string) => {
      getCalls.push(name)
      return parseCookie(target, name)
    },
  })
  const clearOAuthBrowserProofCookie = evaluateFunction<(target: FakeH3Event) => void>(
    source,
    'function clearOAuthBrowserProofCookie(event',
    {
      ...commonScope,
      deleteCookie: (_target: FakeH3Event, name: string, options: CookieOptions) => {
        deleteCalls.push({ name, options })
      },
    },
  )

  return {
    event,
    setCalls,
    getCalls,
    deleteCalls,
    setOAuthBrowserProofCookie,
    getOAuthBrowserProofCookie,
    clearOAuthBrowserProofCookie,
  }
}

test('browser proof generation produces a fresh 32-byte base64url value', () => {
  const source = readWebSource('server/utils/oauth-browser-proof.ts')
  const generateOAuthBrowserProof = evaluateFunction<() => string>(
    source,
    'function generateOAuthBrowserProof()',
    { randomBytes },
  )

  const first = generateOAuthBrowserProof()
  const second = generateOAuthBrowserProof()

  assert.equal(Buffer.from(first, 'base64url').byteLength, 32)
  assert.equal(Buffer.from(second, 'base64url').byteLength, 32)
  assert.match(first, /^[A-Za-z0-9_-]{43}$/)
  assert.match(second, /^[A-Za-z0-9_-]{43}$/)
  assert.notEqual(first, second)
})

test('browser proof cookie uses the dedicated HttpOnly Lax host-only contract', () => {
  const harness = buildOwnerHarness({ appEnv: 'production', webUrl: 'https://app.example.test' })
  const proof = 'proof-value-that-is-never-a-session-token'

  harness.setOAuthBrowserProofCookie(harness.event, proof)
  assert.deepEqual(harness.setCalls, [{
    name: 'advanced-auth.oauth-browser-proof',
    value: proof,
    options: {
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
      path: '/api/bff/auth/oauth/google',
      maxAge: 600,
    },
  }])
  assert.equal('domain' in harness.setCalls[0]!.options, false)

  harness.event.node.req.headers.cookie = 'advanced-auth.oauth-browser-proof=' + proof
  assert.equal(harness.getOAuthBrowserProofCookie(harness.event), proof)
  assert.deepEqual(harness.getCalls, ['advanced-auth.oauth-browser-proof'])

  harness.clearOAuthBrowserProofCookie(harness.event)
  assert.deepEqual(harness.deleteCalls, [{
    name: 'advanced-auth.oauth-browser-proof',
    options: {
      path: '/api/bff/auth/oauth/google',
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
    },
  }])
  assert.equal('domain' in harness.deleteCalls[0]!.options, false)
})

test('browser proof cookie permits HTTP only for explicit local development and fails closed otherwise', () => {
  const developmentHarness = buildOwnerHarness({
    appEnv: 'development',
    webUrl: 'http://localhost:3001',
  })
  developmentHarness.setOAuthBrowserProofCookie(developmentHarness.event, 'local-proof')
  assert.equal(developmentHarness.setCalls[0]!.options.secure, false)

  for (const config of [
    { appEnv: 'production', webUrl: 'http://app.example.test' },
    { appEnv: 'staging', webUrl: 'not a URL' },
    { appEnv: 'production', webUrl: '' },
  ]) {
    const harness = buildOwnerHarness(config)
    assert.throws(
      () => harness.setOAuthBrowserProofCookie(harness.event, 'proof'),
      /OAuth browser proof/,
    )
    assert.deepEqual(harness.setCalls, [])
  }
})

test('browser proof helper never owns Auth.js or challenge-cookie state', () => {
  const source = readWebSource('server/utils/oauth-browser-proof.ts')
  assert.doesNotMatch(source, /clearBffSession|setChallengeCookie|clearChallengeCookie|session-token/)
  assert.doesNotMatch(source, /console\.(log|info|warn|error)/)
})
