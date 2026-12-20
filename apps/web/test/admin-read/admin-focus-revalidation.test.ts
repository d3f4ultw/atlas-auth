import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createContext, runInContext } from 'node:vm'
import ts from 'typescript'
import * as vue from 'vue'
import { compileScript, parse } from 'vue/compiler-sfc'
import { canAccessAdminSection, getAdminSection } from '../../utils/admin-sections'
import { isAdminUuid } from '../../utils/admin-id'
import { createAdminAccountStateIntent, getAdminAccountStateActions } from '../../utils/admin-account-actions'
import { getAdminConfirmationAuthoritySignature } from '../../utils/admin-confirmation-authority'
import { createAdminEmailIntent, getAdminEmailActions } from '../../utils/admin-email-actions'
import { createAdminRoleChangeIntent, getAdminRoleChoices } from '../../utils/admin-role-actions'
import { adminUsersLocationQuery, parseAdminUsersQuery } from '../../utils/admin-users-query'
import type { AdminContext } from '../../utils/admin-read'
import type { AdminMutationIntent } from '../../server/utils/admin-mutation-contract'

const pluginSource = readFileSync(new URL('../../plugins/admin.ts', import.meta.url), 'utf8')
  .replaceAll('import.meta.client', 'true')
const compiledPlugin = ts.transpileModule(pluginSource, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText

const ownerContext: AdminContext = {
  actor_user_id: '00000000-0000-4000-8000-000000000001',
  assigned_role: 'admin',
  effective_role: 'owner',
  account_eligible: true,
  session_assurance: 'local_password_totp_current_epoch',
  capabilities: ['access_administrative_panel', 'list_users', 'view_account_details'],
  available_operations: ['suspend_account', 'disable_account'],
}

interface Deferred<T> {
  promise: Promise<T>
  resolve: (value: T) => void
  reject: (reason?: unknown) => void
}

function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void
  let reject!: (reason?: unknown) => void
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise
    reject = rejectPromise
  })
  return { promise, resolve, reject }
}

function pluginHarness() {
  const route = { path: '/admin/users/current', meta: { middleware: 'admin', adminSection: 'users' } }
  const states = new Map<string, vue.Ref<unknown>>()
  const listeners = new Map<string, (...args: unknown[]) => unknown>()
  const requests: { signal: AbortSignal, deferred: Deferred<unknown> }[] = []
  const destinations: string[] = []
  const clearPendingValues: boolean[] = []
  let routeGuard: ((to: { path: string, meta: Record<string, unknown> }) => unknown) | undefined
  const exports: { default?: (app: unknown) => { provide: { admin: {
    context: vue.Ref<unknown>
    admittedRoute: vue.Ref<string | null>
    revalidationPending: vue.Ref<boolean>
    revalidationInterrupted: vue.Ref<boolean>
    authorize: (path: string, expectedActor?: string) => Promise<number | 'guest'>
    clear: () => void
    markRevalidationInterrupted: () => void
    clearRevalidationInterrupted: () => void
  } } } } = {}
  const app = {
    isHydrating: false,
    runWithContext: (callback: () => unknown) => callback(),
    hook: (name: string, listener: (...args: unknown[]) => unknown) => listeners.set(name, listener),
  }
  const bindings = {
    exports,
    require(path: string) {
      if (path.includes('reload-for-account-change')) return { reloadForAccountChange() {} }
      if (path.includes('admin-sections')) return { canAccessAdminSection, getAdminSection }
      return {
        createAdminReader: () => () => {
          const request = deferred<unknown>()
          requests.push({ signal: new AbortController().signal, deferred: request })
          return request.promise
        },
      }
    },
    defineNuxtPlugin: (plugin: unknown) => plugin,
    useRouter: () => ({
      currentRoute: { value: route },
      resolve: (path: string) => ({ ...route, path }),
      beforeEach: (listener: (to: { path: string, meta: Record<string, unknown> }) => unknown) => {
        routeGuard = listener
      },
    }),
    useAuthSessionLoss: () => ({ handleSessionLoss: () => {} }),
    useState(key: string, initialize: () => unknown) {
      let state = states.get(key)
      if (!state) {
        state = vue.ref(initialize()) as vue.Ref<unknown>
        states.set(key, state)
      }
      return state
    },
    ref: vue.ref,
    readonly: vue.readonly,
    document: {
      hidden: false,
      addEventListener: (name: string, listener: (...args: unknown[]) => unknown) => listeners.set(name, listener),
    },
    window: { addEventListener: (name: string, listener: (...args: unknown[]) => unknown) => listeners.set(name, listener) },
    clearNuxtState(predicate: (key: string) => boolean) {
      clearPendingValues.push(Boolean(states.get('admin-revalidation-pending')?.value))
      for (const key of states.keys()) {
        if (predicate(key)) states.delete(key)
      }
    },
    navigateTo(path: string) {
      destinations.push(path)
    },
  }
  new Function(...Object.keys(bindings), compiledPlugin)(...Object.values(bindings))
  assert.ok(exports.default)
  const { provide: { admin } } = exports.default(app)
  return { admin, app, listeners, states, requests, destinations, clearPendingValues, routeGuard: (to: { path: string, meta: Record<string, unknown> }) => routeGuard?.(to) }
}

test('focus marks revalidation pending before clearing protected reads and releases it after fresh context', async () => {
  const h = pluginHarness()
  const context = h.states.get('admin-context')!
  const route = h.states.get('admin-route')!
  context.value = ownerContext
  route.value = '/admin/users/current'

  const verify = h.listeners.get('focus')?.() as Promise<void>
  assert.equal(h.states.get('admin-revalidation-pending')?.value, true)
  assert.equal(context.value, null)
  assert.equal(route.value, null)
  assert.deepEqual(h.clearPendingValues, [true])
  assert.equal(h.requests.length, 1)

  h.requests[0]?.deferred.resolve(ownerContext)
  await verify
  assert.deepEqual(context.value, ownerContext)
  assert.equal(route.value, '/admin/users/current')
  assert.equal(h.states.get('admin-revalidation-pending')?.value, false)
})

test('focus verification failure clears pending state and keeps the existing fail-closed redirect', async () => {
  const h = pluginHarness()
  h.states.get('admin-context')!.value = ownerContext
  h.states.get('admin-route')!.value = '/admin/users/current'

  const verify = h.listeners.get('focus')?.() as Promise<void>
  assert.equal(h.states.get('admin-revalidation-pending')?.value, true)
  h.requests[0]?.deferred.reject(Object.assign(new Error('unavailable'), { statusCode: 503 }))
  await verify

  assert.equal(h.states.get('admin-context')?.value, null)
  assert.equal(h.states.get('admin-route')?.value, null)
  assert.equal(h.states.get('admin-revalidation-pending')?.value, false)
  assert.deepEqual(h.destinations, ['/'])
})

test('a canceled focus check cannot clear a newer pending check', async () => {
  const h = pluginHarness()
  h.states.get('admin-context')!.value = ownerContext
  h.states.get('admin-route')!.value = '/admin/users/current'

  const first = h.listeners.get('focus')?.() as Promise<void>
  h.admin.clear()
  assert.equal(h.states.get('admin-revalidation-pending')?.value, false)

  const second = h.listeners.get('focus')?.() as Promise<void>
  assert.equal(h.states.get('admin-revalidation-pending')?.value, true)
  h.requests[0]?.deferred.resolve(ownerContext)
  await first
  assert.equal(h.states.get('admin-revalidation-pending')?.value, true)

  h.requests[1]?.deferred.resolve(ownerContext)
  await second
  assert.equal(h.states.get('admin-revalidation-pending')?.value, false)
})

test('an interrupted review survives same-route refresh and clears when leaving its route', async () => {
  const h = pluginHarness()
  h.states.get('admin-context')!.value = ownerContext
  h.states.get('admin-route')!.value = '/admin/users/current'
  h.admin.markRevalidationInterrupted()

  const verify = h.listeners.get('focus')?.() as Promise<void>
  h.requests[0]?.deferred.resolve(ownerContext)
  await verify
  assert.equal(h.admin.revalidationInterrupted.value, true)

  h.routeGuard({ path: '/admin/users/current', meta: { middleware: 'admin' } })
  assert.equal(h.admin.revalidationInterrupted.value, true)

  h.routeGuard({ path: '/admin/users/another', meta: { middleware: 'admin' } })
  assert.equal(h.admin.revalidationInterrupted.value, false)
})

test('confirmation authority requires a matching authenticated actor and valid continuity', () => {
  const session = {
    user: { id: ownerContext.actor_user_id },
    adminSessionContinuity: 'a'.repeat(43),
  }
  const signature = getAdminConfirmationAuthoritySignature('authenticated', session, ownerContext)
  assert.equal(typeof signature, 'string')

  assert.equal(getAdminConfirmationAuthoritySignature('loading', session, ownerContext), null)
  assert.equal(getAdminConfirmationAuthoritySignature('unauthenticated', session, ownerContext), null)
  assert.equal(getAdminConfirmationAuthoritySignature('authenticated', null, ownerContext), null)
  assert.equal(getAdminConfirmationAuthoritySignature('authenticated', { user: {} }, ownerContext), null)
  assert.equal(getAdminConfirmationAuthoritySignature('authenticated', {
    user: { id: ownerContext.actor_user_id },
    adminSessionContinuity: 'invalid',
  }, ownerContext), null)
  assert.equal(getAdminConfirmationAuthoritySignature('authenticated', session, null), null)
  assert.equal(getAdminConfirmationAuthoritySignature('authenticated', {
    ...session,
    user: { id: '00000000-0000-4000-8000-000000000099' },
  }, ownerContext), null)

  const reordered = getAdminConfirmationAuthoritySignature('authenticated', session, {
    ...ownerContext,
    capabilities: [...ownerContext.capabilities].reverse(),
    available_operations: [...ownerContext.available_operations].reverse(),
  })
  assert.equal(reordered, signature)

  const changedContinuity = getAdminConfirmationAuthoritySignature('authenticated', {
    ...session,
    adminSessionContinuity: 'b'.repeat(43),
  }, ownerContext)
  const changedAuthority = getAdminConfirmationAuthoritySignature('authenticated', session, {
    ...ownerContext,
    available_operations: ['change_role'],
  })
  assert.notEqual(changedContinuity, signature)
  assert.notEqual(changedAuthority, signature)
})

interface PageState {
  beginAccountStateAction: (action: 'suspend_account') => void
  closeActionConfirmation: () => void
  actionIntent: vue.Ref<AdminMutationIntent | null>
  canConfirmAction: vue.ComputedRef<boolean>
  administrativeActionsReady: vue.ComputedRef<boolean>
  accountStateActions: vue.ComputedRef<string[]>
  mounted: vue.Ref<boolean>
  revalidationRetryNotice: vue.Ref<boolean>
  showRevalidationRetryNotice: vue.ComputedRef<boolean>
}

interface PageTestTarget {
  user_id: string
  email: string
  assigned_role: 'user'
  status: 'active' | 'suspended'
  email_verified: boolean
  available_actions: ('suspend_account' | 'disable_account' | 'reactivate_account')[]
}

test('account detail requires fresh authority and target before a deliberate second action click', async () => {
  const source = readFileSync(new URL('../../pages/admin/users/[id].vue', import.meta.url), 'utf8')
  const { descriptor, errors } = parse(source)
  assert.deepEqual(errors, [])
  const script = compileScript(descriptor, { id: 'admin-focus-revalidation-page' }).content
    .replaceAll('import.meta.server', 'false')
  const compiledPage = ts.transpileModule(script, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText
  const userId = '00000000-0000-4000-8000-000000000123'
  const activeTarget: PageTestTarget = {
    user_id: userId,
    email: 'target@example.test',
    assigned_role: 'user',
    status: 'active',
    email_verified: true,
    available_actions: ['suspend_account', 'disable_account'],
  }
  const target = vue.ref<PageTestTarget | null>(activeTarget)
  const pending = vue.ref(false)
  const interrupted = vue.ref(false)
  const userPending = vue.ref(false)
  const context = vue.ref<typeof ownerContext | null>(ownerContext)
  const authSession = vue.ref({ user: { id: ownerContext.actor_user_id }, adminSessionContinuity: 'a'.repeat(43) })
  const authStatus = vue.ref('authenticated')
  const modules: Record<string, unknown> = {
    vue,
    h3: { setResponseStatus() {} },
    '~/utils/admin-id': { isAdminUuid },
    '~/utils/admin-users-query': { adminUsersLocationQuery, parseAdminUsersQuery },
    '~/utils/admin-account-actions': { createAdminAccountStateIntent, getAdminAccountStateActions },
    '~/utils/admin-confirmation-authority': { getAdminConfirmationAuthoritySignature },
    '~/utils/admin-email-actions': { createAdminEmailIntent, getAdminEmailActions },
    '~/utils/admin-role-actions': { createAdminRoleChangeIntent, getAdminRoleChoices },
    '~/components/admin/UserSessions.vue': {},
    '~/components/admin/AdminConfirmAccessModal.vue': {},
  }
  const exports = {}
  let mountCallback = () => {}
  const sandbox = createContext({
    exports,
    require(name: string) {
      assert.ok(Object.hasOwn(modules, name), `Unexpected component import: ${name}`)
      return modules[name]
    },
    definePageMeta() {},
    useRoute: () => ({ params: { id: userId }, query: {} }),
    useI18n: () => ({ t: (key: string) => key }),
    useAuth: () => ({ data: authSession, status: authStatus }),
    useAdminUser: () => ({ data: target, pending: userPending, error: vue.ref(null), refresh() {} }),
    useAdminContext: () => ({
      context,
      revalidationPending: pending,
      revalidationInterrupted: interrupted,
      markRevalidationInterrupted: () => { interrupted.value = true },
      clearRevalidationInterrupted: () => { interrupted.value = false },
    }),
    useState: (_key: string, initialize: () => unknown) => vue.ref(initialize()),
    computed: vue.computed,
    ref: vue.ref,
    shallowRef: vue.shallowRef,
    watch: vue.watch,
    onMounted: (callback: () => void) => { mountCallback = callback },
  })
  runInContext(compiledPage, sandbox)
  const component = (exports as { default: { setup: (props: object, context: object) => Promise<PageState> } }).default
  const scope = vue.effectScope()
  const state = await scope.run(() => component.setup({}, { expose() {} }))!
  try {
    assert.equal(state.mounted.value, false)
    assert.equal(state.administrativeActionsReady.value, false)
    assert.deepEqual(state.accountStateActions.value, ['suspend_account', 'disable_account'])
    state.beginAccountStateAction('suspend_account')
    assert.equal(state.actionIntent.value, null)
    assert.equal(state.revalidationRetryNotice.value, true)

    mountCallback()
    assert.equal(state.administrativeActionsReady.value, true)

    authStatus.value = 'loading'
    assert.equal(state.administrativeActionsReady.value, false)
    assert.equal(state.showRevalidationRetryNotice.value, true)
    authSession.value = { user: { id: ownerContext.actor_user_id }, adminSessionContinuity: 'invalid' }
    assert.equal(state.administrativeActionsReady.value, false)
    authSession.value = { user: { id: '00000000-0000-4000-8000-000000000099' }, adminSessionContinuity: 'a'.repeat(43) }
    assert.equal(state.administrativeActionsReady.value, false)
    authSession.value = { user: { id: ownerContext.actor_user_id }, adminSessionContinuity: 'a'.repeat(43) }
    authStatus.value = 'authenticated'
    assert.equal(state.administrativeActionsReady.value, true)

    state.revalidationRetryNotice.value = false
    target.value = null
    pending.value = true
    assert.equal(state.revalidationRetryNotice.value, false)
    assert.equal(state.showRevalidationRetryNotice.value, true)
    assert.equal(interrupted.value, false)
    pending.value = false
    target.value = activeTarget
    assert.equal(state.showRevalidationRetryNotice.value, false)

    state.beginAccountStateAction('suspend_account')
    assert.equal((state.actionIntent.value as AdminMutationIntent | null)?.action, 'suspend_account')
    assert.equal(state.canConfirmAction.value, true)

    pending.value = true
    assert.deepEqual(state.accountStateActions.value, ['suspend_account', 'disable_account'])
    assert.equal(state.canConfirmAction.value, false)
    assert.equal(state.revalidationRetryNotice.value, true)
    assert.equal(interrupted.value, true)
    state.closeActionConfirmation()
    state.beginAccountStateAction('suspend_account')
    assert.equal(state.actionIntent.value, null)
    assert.equal(state.canConfirmAction.value, false)

    pending.value = false
    userPending.value = true
    assert.deepEqual(state.accountStateActions.value, ['suspend_account', 'disable_account'])
    state.beginAccountStateAction('suspend_account')
    assert.equal(state.actionIntent.value, null)
    assert.equal(state.revalidationRetryNotice.value, true)

    userPending.value = false
    context.value = null
    assert.deepEqual(state.accountStateActions.value, ['suspend_account', 'disable_account'])
    assert.equal(state.administrativeActionsReady.value, false)
    state.beginAccountStateAction('suspend_account')
    assert.equal(state.actionIntent.value, null)
    assert.equal(state.revalidationRetryNotice.value, true)

    context.value = ownerContext
    target.value = { ...target.value!, status: 'suspended', available_actions: ['reactivate_account'] }
    state.beginAccountStateAction('suspend_account')
    assert.equal(state.actionIntent.value, null)
    assert.equal(state.revalidationRetryNotice.value, true)

    target.value = { ...target.value!, status: 'active', available_actions: ['suspend_account', 'disable_account'] }
    state.beginAccountStateAction('suspend_account')
    const refreshedIntent = state.actionIntent.value as AdminMutationIntent | null
    assert.equal(refreshedIntent?.expected_target.status, 'active')
    assert.equal(state.revalidationRetryNotice.value, false)
    assert.equal(interrupted.value, false)
    assert.equal(state.canConfirmAction.value, true)
  } finally {
    scope.stop()
  }
})
