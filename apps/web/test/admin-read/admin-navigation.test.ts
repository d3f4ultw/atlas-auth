import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'
import { canAccessAdminSection, getAdminSection } from '../../utils/admin-sections'

const browserSource = readFileSync(new URL('../../plugins/admin.ts', import.meta.url), 'utf8')
  .replaceAll('import.meta.client', 'true')
const compiled = ts.transpileModule(browserSource, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText
const context = {
  actor_user_id: '00000000-0000-4000-8000-000000000001',
  assigned_role: 'admin',
  effective_role: 'admin',
  account_eligible: true,
  session_assurance: 'local_password_totp_current_epoch',
  capabilities: ['access_administrative_panel'],
  available_operations: [],
}

function harness(hydrating = false, destinations?: string[], section?: 'users' | 'audit') {
  const route = { path: '/admin/current', meta: { middleware: 'admin' as const, adminSection: section } }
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
  const requests: { kind: string, signal: AbortSignal, complete: (value?: unknown) => void }[] = []
  let sessionLosses = 0
  let clearedState = 0
  let reloads = 0
  const exports: { default?: (app: unknown) => { provide: { admin: {
      authorize: (path: string, expectedActor?: string) => Promise<number>
      revalidateSession: (expectedActor: string) => Promise<void>
      context: { value: unknown }
      admittedRoute: { value: string | null }
      invalidateOperation: (impact?: { action: 'suspend_account', targetId: string }) => Promise<void>
      registerRead: (callback: (impact: { action: string, targetId: string } | undefined, phase: 'evict' | 'refresh') => unknown) => () => void
    } } } } = {}
  const bindings = {
    exports,
    require: (path: string) => path.includes('reload-for-account-change')
      ? { reloadForAccountChange: () => { reloads++ } }
      : path.includes('admin-sections')
      ? { canAccessAdminSection, getAdminSection }
      : {
          createAdminReader: () => (_kind: string, _id: string, _query: unknown, signal: AbortSignal) =>
            new Promise(resolve => requests.push({ kind: _kind, signal, complete: (value = context) => resolve(value) })),
        },
    defineNuxtPlugin: (plugin: unknown) => plugin,
    useRouter: () => ({ currentRoute: { value: route }, resolve: () => route, beforeEach: () => {} }),
    useAuthSessionLoss: () => ({ handleSessionLoss: () => { sessionLosses++ } }),
    useState: (key: string, initial: () => unknown) => ({
      value: key === 'admin-context' ? context : key === 'admin-route' ? route.path : initial(),
    }),
    ref: (value: unknown) => ({ value }),
    document,
    window: {
      addEventListener: (name: string, listener: () => unknown) => listeners.set(name, listener),
      location: { reload: () => { reloads++ } },
    },
    clearNuxtState: () => { clearedState++ },
    navigateTo: (path: string) => destinations ? destinations.push(path) : assert.fail('authorization should not redirect'),
  }
  new Function(...Object.keys(bindings), compiled)(...Object.values(bindings))
  assert.ok(exports.default)
  const { provide: { admin } } = exports.default(app)
  return { admin, app, document, requests, listeners, sessionLosses: () => sessionLosses, clearedState: () => clearedState, reloads: () => reloads }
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

test('admission does not publish context for a protected section without its capability', async () => {
  const h = harness(false, undefined, 'audit')
  const authorization = h.admin.authorize('/admin/current')
  h.requests[0]?.complete({ ...context, capabilities: ['access_administrative_panel', 'list_users'] })
  assert.equal(await authorization, 403)
  assert.equal(h.admin.context.value, null)
  assert.equal(h.admin.admittedRoute.value, null)

  const next = h.admin.authorize('/admin/current')
  h.requests[1]?.complete({ ...context, capabilities: ['access_administrative_panel', 'view_administrative_audit'] })
  assert.equal(await next, 200)
  assert.equal(h.admin.admittedRoute.value, '/admin/current')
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

test('fresh same-authority context updates without clearing and keeps operation invalidation scoped', async () => {
  const h = harness()
  const phases: string[] = []
  h.admin.registerRead((_impact, phase) => {
    phases.push(phase)
    return phase === 'evict' ? true : undefined
  })

  const invalidation = h.admin.invalidateOperation({ action: 'suspend_account', targetId: 'target' })
  await Promise.resolve()
  assert.equal(h.requests.length, 1)
  h.requests[0]?.complete({
    ...context,
    assigned_role: 'admin',
    effective_role: 'admin',
    account_eligible: true,
    session_assurance: 'local_password_totp_current_epoch',
    available_operations: ['suspend_account'],
  })
  await invalidation

  assert.deepEqual(h.admin.context.value, {
    ...context,
    assigned_role: 'admin',
    effective_role: 'admin',
    account_eligible: true,
    session_assurance: 'local_password_totp_current_epoch',
    available_operations: ['suspend_account'],
  })
  assert.deepEqual(phases, ['evict', 'refresh'])
  assert.equal(h.clearedState(), 0)
})

test('queued operation checks from a previous route admission do not issue another context read', async () => {
  const h = harness()
  const first = h.admin.invalidateOperation({ action: 'suspend_account', targetId: 'first' })
  await Promise.resolve()
  assert.equal(h.requests.length, 1)
  const queued = h.admin.invalidateOperation({ action: 'suspend_account', targetId: 'queued' })

  const authorization = h.admin.authorize('/admin/next')
  assert.equal(h.requests.length, 2)
  h.requests[1]?.complete({
    ...context,
    assigned_role: 'admin',
    effective_role: 'admin',
    account_eligible: true,
    session_assurance: 'local_password_totp_current_epoch',
    available_operations: [],
  })
  assert.equal(await authorization, 200)
  h.requests[0]?.complete(context)
  await Promise.all([first, queued])

  assert.equal(h.requests.length, 2)
  assert.equal(h.admin.admittedRoute.value, '/admin/next')
})

test('session replacement aborts obsolete admission work before publishing fresh context', async () => {
  const h = harness()
  const obsolete = h.admin.authorize('/admin/old')
  const obsoleteSignal = h.requests[0]!.signal

  const revalidation = h.admin.revalidateSession(context.actor_user_id)
  assert.equal(obsoleteSignal.aborted, true)
  assert.equal(h.admin.context.value, null)
  assert.equal(h.admin.admittedRoute.value, null)
  assert.equal(h.requests.length, 2)
  await h.listeners.get('focus')?.()
  assert.equal(h.requests.length, 2, 'focus cannot supersede the replacement admission')
  h.requests[1]?.complete(context)
  await revalidation
  h.requests[0]?.complete({ ...context, assigned_role: 'support' })
  assert.equal(await obsolete, 0)

  assert.equal(h.admin.context.value, context)
  assert.equal(h.admin.admittedRoute.value, '/admin/current')
})

test('a replacement admission with a mismatched actor clears private state without session loss', async () => {
  const destinations: string[] = []
  const h = harness(false, destinations)
  const revalidation = h.admin.revalidateSession('00000000-0000-4000-8000-000000000002')
  h.requests[0]?.complete(context)
  await revalidation

  assert.equal(h.admin.context.value, null)
  assert.equal(h.admin.admittedRoute.value, null)
  assert.deepEqual(destinations, ['/'])
  assert.equal(h.sessionLosses(), 0)
})


test('a confirmed account switch reloads the ordinary profile shell during expected-actor admission', async () => {
  const h = harness()
  const revalidation = h.admin.revalidateSession('00000000-0000-4000-8000-000000000002')
  h.requests[0]?.complete({ ...context, actor_user_id: '00000000-0000-4000-8000-000000000002' })
  await revalidation

  assert.equal(h.reloads(), 1)
  assert.equal(h.admin.context.value, null)
  assert.equal(h.admin.admittedRoute.value, null)
  assert.equal(h.sessionLosses(), 0)
})

test('same-account session replacement keeps the ordinary administrative flow without reload', async () => {
  const h = harness()
  const revalidation = h.admin.revalidateSession(context.actor_user_id)
  h.requests[0]?.complete({ ...context, available_operations: ['suspend_account'] })
  await revalidation

  assert.equal(h.reloads(), 0)
  assert.equal((h.admin.context.value as typeof context | null)?.actor_user_id, context.actor_user_id)
  assert.deepEqual((h.admin.context.value as typeof context | null)?.available_operations, ['suspend_account'])
})
