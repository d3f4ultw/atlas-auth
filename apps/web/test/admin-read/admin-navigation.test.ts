import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'

const browserSource = readFileSync(new URL('../../plugins/admin.ts', import.meta.url), 'utf8')
  .replaceAll('import.meta.client', 'true')
const compiled = ts.transpileModule(browserSource, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText
const context = {
  actor_user_id: '00000000-0000-4000-8000-000000000001',
  capabilities: ['access_administrative_panel'],
}

function harness(hydrating = false) {
  const route = { path: '/admin/current', meta: { middleware: 'admin' } }
  const listeners = new Map<string, () => unknown>()
  const document = {
    hidden: false,
    addEventListener: (name: string, listener: () => unknown) => listeners.set(name, listener),
  }
  const app = {
    isHydrating: hydrating,
    runWithContext: (callback: () => unknown) => callback(),
    hook: (name: string, listener: () => unknown) => listeners.set(name, listener),
  }
  const requests: { signal: AbortSignal, complete: () => void }[] = []
  let sessionLosses = 0
  const exports: { default?: (app: unknown) => { provide: { admin: {
      authorize: (path: string) => Promise<number>
      context: { value: unknown }
      admittedRoute: { value: string | null }
    } } } } = {}
  const bindings = {
    exports,
    require: () => ({
      createAdminReader: () => (_kind: string, _id: string, _query: unknown, signal: AbortSignal) =>
        new Promise(resolve => requests.push({ signal, complete: () => resolve(context) })),
    }),
    defineNuxtPlugin: (plugin: unknown) => plugin,
    useRouter: () => ({ currentRoute: { value: route }, beforeEach: () => {} }),
    useAuthSessionLoss: () => ({ handleSessionLoss: () => { sessionLosses++ } }),
    useState: (key: string, initial: () => unknown) => ({
      value: key === 'admin-context' ? context : key === 'admin-route' ? route.path : initial(),
    }),
    ref: (value: unknown) => ({ value }),
    document,
    window: { addEventListener: (name: string, listener: () => unknown) => listeners.set(name, listener) },
    clearNuxtState: () => {},
    navigateTo: () => assert.fail('authorization should not redirect'),
  }
  new Function(...Object.keys(bindings), compiled)(...Object.values(bindings))
  assert.ok(exports.default)
  const { provide: { admin } } = exports.default(app)
  return { admin, app, document, requests, listeners, sessionLosses: () => sessionLosses }
}

test('focus does not replace an in-flight authorization for the navigation destination', async () => {
  const h = harness()
  const authorization = h.admin.authorize('/admin/destination')
  assert.equal(h.requests.length, 1)

  await h.listeners.get('focus')?.()
  assert.equal(h.requests.length, 1)
  assert.equal(h.requests[0]?.signal.aborted, false)

  h.requests[0]?.complete()
  assert.equal(await authorization, 200)
  assert.equal(h.admin.admittedRoute.value, '/admin/destination')
  assert.equal(h.sessionLosses(), 0)
})

test('admission invalidated by visibility during hydration recovers at suspense resolution', async () => {
  const h = harness(true)
  h.document.hidden = true
  h.listeners.get('visibilitychange')?.()
  assert.equal(h.admin.context.value, null)

  h.document.hidden = false
  h.listeners.get('visibilitychange')?.()
  assert.equal(h.requests.length, 0)

  h.app.isHydrating = false
  h.listeners.get('app:suspense:resolve')?.()
  assert.equal(h.requests.length, 1)
  h.requests[0]?.complete()
  await Promise.resolve()
  assert.equal(h.admin.admittedRoute.value, '/admin/current')
  assert.deepEqual(h.admin.context.value, context)
})
