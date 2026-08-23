import assert from 'node:assert/strict'
import { test } from 'node:test'
import { resolvePostAuthRoute } from '../../utils/post-auth-route'
import { extractFunctionBody, readWebSource, transpileTs } from '../logout-session-sync/helpers'

const DEFAULT_ROUTE = '/dashboard'

test('resolvePostAuthRoute accepts internal paths and preserves safe query strings', () => {
  for (const route of ['/dashboard', '/home', '/app', '/projects', '/projects?tab=active']) {
    assert.equal(resolvePostAuthRoute(route), route)
  }
})

test('resolvePostAuthRoute falls back for unsafe, malformed, and empty values', () => {
  const invalidValues: unknown[] = [
    undefined,
    null,
    42,
    '',
    '   ',
    'https://evil.example',
    '//evil.example',
    'javascript:alert(1)',
    '/\\evil.example',
    '/line\nbreak',
    '/line%0d%0abreak',
    '/projects#fragment',
  ]

  for (const value of invalidValues) {
    assert.equal(resolvePostAuthRoute(value), DEFAULT_ROUTE, String(value))
  }
})

test('Nuxt declares the route for native runtime override without a configured destination', () => {
  const source = readWebSource('nuxt.config.ts')

  assert.match(source, /postAuthRoute: ''/)
  assert.doesNotMatch(source, /postAuthRoute:\s*['"]\/dashboard['"]|postAuthRoute:\s*process\.env\./)
})

const clientConsumers = [
  'pages/login.vue',
  'pages/email-verification/challenge.vue',
  'pages/2fa/challenge.vue',
] as const

test('client post-auth consumers use the public runtime route and preserve auth refresh ordering', () => {
  for (const relativePath of clientConsumers) {
    const source = readWebSource(relativePath)
    assert.match(source, /resolvePostAuthRoute\(runtimeConfig\.public\.postAuthRoute\)/, relativePath)
    assert.match(source, /navigateTo\(postAuthRoute\)/, relativePath)

    const refreshIndex = source.indexOf('await refreshAuth()')
    const destinationIndex = source.indexOf('navigateTo(postAuthRoute)')
    assert.ok(refreshIndex >= 0, `${relativePath} must refresh auth before navigation`)
    assert.ok(destinationIndex > refreshIndex, `${relativePath} must navigate after auth refresh`)
    assert.doesNotMatch(source, /navigateTo\(['"]\/dashboard['"]\)/, relativePath)
  }
})

test('login intermediate challenge redirects remain unchanged', () => {
  const source = readWebSource('pages/login.vue')
  assert.match(source, /navigateTo\('\/email-verification\/challenge\?codeSent=0'\)/)
  assert.match(source, /navigateTo\('\/2fa\/challenge'\)/)
})

test('OAuth callback uses the shared runtime route only for successful session completion', () => {
  const source = readWebSource('server/api/bff/auth/oauth/google/callback.get.ts')
  assert.match(source, /useRuntimeConfig\(event\)/)
  assert.match(source, /resolvePostAuthRoute\(runtimeConfig\.public\.postAuthRoute\)/)
  assert.match(source, /sendRedirect\(event, postAuthRoute, 302\)/)
  assert.match(source, /sendRedirect\(event, '\/2fa\/challenge', 302\)/)
  assert.match(source, /sendRedirect\(event, '\/login\?error=oauth', 302\)/)
  assert.doesNotMatch(source, /sendRedirect\(event, '\/dashboard', 302\)/)
})

test('guest middleware resolves the same destination for SSR and CSR', () => {
  const source = readWebSource('middleware/guest.ts')
  const snippet = transpileTs(extractFunctionBody(source, 'defineNuxtRouteMiddleware'))
  const scope: Readonly<Record<string, unknown>> = {
    defineNuxtRouteMiddleware: (handler: () => unknown) => handler,
    navigateTo: (route: string) => ({ route }),
    resolvePostAuthRoute,
    useAuth: () => ({ status: { value: 'authenticated' } }),
    useRuntimeConfig: () => ({ public: { postAuthRoute: '/home' } }),
  }
  const names = Object.keys(scope)
  const factory = Function(...names, `return (${snippet.trim().replace(/;$/, '')})`)
  const middleware = factory(...names.map(name => scope[name])) as () => unknown

  assert.deepEqual(middleware(), { route: '/home' })
  assert.match(source, /navigateTo\(resolvePostAuthRoute\(runtimeConfig\.public\.postAuthRoute\)\)/)
  assert.doesNotMatch(source, /navigateTo\(['"]\/dashboard['"]\)/)
})

test('guest middleware leaves loading and unauthenticated users alone', () => {
  const source = readWebSource('middleware/guest.ts')
  const snippet = transpileTs(extractFunctionBody(source, 'defineNuxtRouteMiddleware'))

  for (const status of ['loading', 'unauthenticated'] as const) {
    const scope: Readonly<Record<string, unknown>> = {
      defineNuxtRouteMiddleware: (handler: () => unknown) => handler,
      navigateTo: (route: string) => ({ route }),
      resolvePostAuthRoute,
      useAuth: () => ({ status: { value: status } }),
      useRuntimeConfig: () => ({ public: { postAuthRoute: '/home' } }),
    }
    const names = Object.keys(scope)
    const factory = Function(...names, `return (${snippet.trim().replace(/;$/, '')})`)
    const middleware = factory(...names.map(name => scope[name])) as () => unknown

    assert.equal(middleware(), undefined, status)
  }
})
