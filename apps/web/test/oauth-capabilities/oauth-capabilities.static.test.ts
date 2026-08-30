import assert from 'node:assert/strict'
import { test, describe } from 'node:test'
import { readWebSource, transpileTs } from '../logout-session-sync/helpers'

const composableSource = readWebSource('composables/useOAuthCapabilities.ts')
const loginSource = readWebSource('pages/login.vue')
const registerSource = readWebSource('pages/register.vue')

function extractComputedBody(source: string, variableName: string): string {
  const re = new RegExp(
    String.raw`const ${variableName}\s*=\s*computed\s*\(\s*\(\s*\)\s*=>\s*([^\n]+?)\s*\)`,
    'm',
  )
  const m = source.match(re)
  if (!m?.[1]) {
    throw new Error(`computed body not found for ${variableName}`)
  }
  return m[1].trim()
}

function evalExpression<T>(tsExpr: string, scope: Record<string, unknown>): T {
  const js = transpileTs(`const __x = ${tsExpr};`).trim()
  const bare = js.replace(/^const __x\s*=\s*/, '').replace(/;\s*$/, '')
  const keys = Object.keys(scope)
  const vals = keys.map(k => scope[k])
  const fn = new Function(...keys, `return (${bare})`) as (...args: unknown[]) => T
  return fn(...vals)
}

describe('default factory (fail-closed)', () => {
  const defaultMatch = composableSource.match(/default:\s*\(\)\s*=>\s*\(\s*\{\s*google_oauth_enabled:\s*false\s*\}\s*\)/)
  if (!defaultMatch) throw new Error('default factory not found in composable')

  const defaultFactoryJs = transpileTs(`const __d = (${defaultMatch[0].replace(/^default:\s*/, '')});`)
    .replace(/^const __d\s*=\s*/, '')
    .replace(/;\s*$/, '')

  test('default factory returns { google_oauth_enabled: false }', () => {
    const fn = new Function(`return (${defaultFactoryJs})()`) as () => unknown
    const result = fn()
    assert.deepStrictEqual(result, { google_oauth_enabled: false })
  })

  test('default factory produces a single-key object', () => {
    const fn = new Function(`return (${defaultFactoryJs})()`) as () => Record<string, unknown>
    const result = fn()
    assert.deepStrictEqual(Object.keys(result).sort(), ['google_oauth_enabled'])
  })
})

describe('googleOAuthEnabled predicate', () => {
  const body = extractComputedBody(composableSource, 'googleOAuthEnabled')

  test('returns true when google_oauth_enabled is true', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilities: { value: { google_oauth_enabled: true } },
      oauthCapabilitiesPending: { value: false },
    })
    assert.strictEqual(result, true)
  })

  test('returns false when google_oauth_enabled is false', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilities: { value: { google_oauth_enabled: false } },
      oauthCapabilitiesPending: { value: false },
    })
    assert.strictEqual(result, false)
  })

  test('returns false when capabilities response is an empty object', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilities: { value: {} },
      oauthCapabilitiesPending: { value: false },
    })
    assert.strictEqual(result, false)
  })

  test('returns false when capabilities data is null', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilities: { value: null },
      oauthCapabilitiesPending: { value: false },
    })
    assert.strictEqual(result, false)
  })

  test('returns false when capabilities data is undefined', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilities: { value: undefined },
      oauthCapabilitiesPending: { value: false },
    })
    assert.strictEqual(result, false)
  })

  test('returns false for non-boolean google_oauth_enabled (1 is not === true)', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilities: { value: { google_oauth_enabled: 1 } },
      oauthCapabilitiesPending: { value: false },
    })
    assert.strictEqual(result, false)
  })
})

describe('showGoogleOAuthSection predicate', () => {
  const body = extractComputedBody(composableSource, 'showGoogleOAuthSection')

  test('returns true while pending (skeleton visible)', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilitiesPending: { value: true },
      googleOAuthEnabled: { value: false },
    })
    assert.strictEqual(result, true)
  })

  test('returns true when enabled and not pending (button visible)', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilitiesPending: { value: false },
      googleOAuthEnabled: { value: true },
    })
    assert.strictEqual(result, true)
  })

  test('returns true when both pending and enabled', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilitiesPending: { value: true },
      googleOAuthEnabled: { value: true },
    })
    assert.strictEqual(result, true)
  })

  test('returns false when neither pending nor enabled (section hidden)', () => {
    const result = evalExpression<boolean>(body, {
      oauthCapabilitiesPending: { value: false },
      googleOAuthEnabled: { value: false },
    })
    assert.strictEqual(result, false)
  })
})

describe('composable structure', () => {
  test('exactly one useFetch call (no duplicate requests)', () => {
    const matches = composableSource.match(/\buseFetch\b/g)
    assert.ok(matches, 'composable must contain useFetch')
    assert.strictEqual(matches.length, 1, 'composable must have exactly one useFetch call')
  })

  test('useFetch has explicit stable key oauth-capabilities', () => {
    assert.match(
      composableSource,
      /key:\s*['"]oauth-capabilities['"]/,
      'useFetch must have explicit key: oauth-capabilities',
    )
  })

  test('useFetch is awaited', () => {
    assert.match(
      composableSource,
      /await\s+useFetch/,
      'useFetch must be awaited',
    )
  })

  test('useFetch is client-only (server: false) — SSR stays at default, client fetches real capabilities', () => {
    assert.match(
      composableSource,
      /server:\s*false/,
      'useFetch must have server: false to skip the broken SSR in-process path',
    )
    assert.doesNotMatch(
      composableSource,
      /server:\s*true/,
      'useFetch must not have server: true',
    )
  })

  test('no auth session dependency', () => {
    assert.doesNotMatch(
      composableSource,
      /\buseAuth\b/,
      'composable must not depend on useAuth session state',
    )
  })

  test('no logout or signOut dependency', () => {
    assert.doesNotMatch(
      composableSource,
      /signOut|logout/,
      'composable must not depend on logout transitions',
    )
  })

  test('no retry loop or onMounted gate', () => {
    assert.doesNotMatch(composableSource, /setTimeout|setInterval/, 'no retry loop')
    assert.doesNotMatch(composableSource, /onMounted|onBeforeMount/, 'no onMounted gate')
  })

  test('targets the public capabilities endpoint', () => {
    assert.match(
      composableSource,
      /\/api\/bff\/auth\/oauth\/capabilities/,
      'composable must target the public endpoint',
    )
  })
})

describe('deduplication', () => {
  test('login.vue does not call useFetch for capabilities', () => {
    assert.doesNotMatch(
      loginSource,
      /useFetch.*oauth\/capabilities/,
      'login.vue must not call useFetch for capabilities',
    )
  })

  test('register.vue does not call useFetch for capabilities', () => {
    assert.doesNotMatch(
      registerSource,
      /useFetch.*oauth\/capabilities/,
      'register.vue must not call useFetch for capabilities',
    )
  })

  test('both pages await the shared composable', () => {
    assert.match(loginSource, /await\s+useOAuthCapabilities\s*\(/, 'login must await composable')
    assert.match(registerSource, /await\s+useOAuthCapabilities\s*\(/, 'register must await composable')
  })
})

describe('page wiring', () => {
  test('login template gates OAuth on mounted state and capabilities', () => {
    assert.match(loginSource, /v-if="isAppMounted && showGoogleOAuthSection"/, 'template gate')
  })

  test('login continueWithGoogle guards on googleOAuthEnabled.value', () => {
    assert.match(loginSource, /googleOAuthEnabled\.value/, 'button guard')
  })

  test('register template gates OAuth on mounted state and capabilities', () => {
    assert.match(registerSource, /v-if="isAppMounted && showGoogleOAuthSection"/, 'template gate')
  })

  test('register signUpWithGoogle guards on googleOAuthEnabled.value', () => {
    assert.match(registerSource, /googleOAuthEnabled\.value/, 'button guard')
  })

  test('login removed local OAuthCapabilities interface', () => {
    assert.doesNotMatch(loginSource, /interface OAuthCapabilities/, 'no local interface')
  })

  test('register removed local OAuthCapabilities interface', () => {
    assert.doesNotMatch(registerSource, /interface OAuthCapabilities/, 'no local interface')
  })
})
