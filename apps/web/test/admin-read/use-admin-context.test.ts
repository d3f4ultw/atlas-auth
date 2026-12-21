import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { registerHooks, stripTypeScriptTypes } from 'node:module'
import { afterEach, test } from 'node:test'
import { computed, effectScope, nextTick, onScopeDispose, readonly, ref, shallowRef, toValue, watch, type EffectScope, type Ref } from 'vue'
import { useAdminContext, useAdminManageableSessions, useAdminUser, useAdminUsers } from '../../composables/useAdminContext'

// Nuxt replaces import.meta.client in the browser bundle
const clientModuleUrl = new URL('../../composables/useAdminContext.ts?b05-client', import.meta.url)
const clientLoader = registerHooks({
  load(url, context, nextLoad) {
    if (url !== clientModuleUrl.href) return nextLoad(url, context)
    const source = readFileSync(clientModuleUrl, 'utf8').replaceAll('import.meta.client', 'true')
    return { format: 'module', shortCircuit: true, source: stripTypeScriptTypes(source) }
  },
})
const { useAdminManageableSessions: useClientManageableSessions } = await import(clientModuleUrl.href) as
  typeof import('../../composables/useAdminContext')
clientLoader.deregister()

const actorA = '00000000-0000-4000-8000-000000000001'
const actorB = '00000000-0000-4000-8000-000000000002'
const scopes: EffectScope[] = []
const states = new Map<string, { value: unknown }>()
let activeApp: { $admin: AdminState, isHydrating: boolean, runWithContext: <T>(callback: () => T) => T } | undefined

interface AdminState {
  context: ReturnType<typeof ref<unknown>>
  admittedRoute: ReturnType<typeof ref<string | null>>
  revalidationPending: ReturnType<typeof ref<boolean>>
  revalidationInterrupted: ReturnType<typeof ref<boolean>>
  generation: ReturnType<typeof ref<number>>
  requests: Map<string, Promise<unknown>>
  signal: () => AbortSignal
  read: (kind: string, id: string, query: Record<string, unknown>, signal: AbortSignal) => Promise<unknown>
  clear: () => void
  markRevalidationInterrupted: () => void
  clearRevalidationInterrupted: () => void
  invalidateOperation: (impact?: { action: 'change_role' | 'suspend_account' | 'disable_account' | 'reactivate_account' | 'revoke_session' | 'send_password_recovery_email' | 'resend_email_verification', targetId: string }) => Promise<void>
  registerRead: (invalidate: (impact: { action: 'change_role' | 'suspend_account' | 'disable_account' | 'reactivate_account' | 'revoke_session' | 'send_password_recovery_email' | 'resend_email_verification', targetId: string } | undefined, phase: 'evict' | 'refresh') => boolean | Promise<void> | undefined) => () => void
}

interface Deferred<T> {
  promise: Promise<T>
  resolve: (value: T) => void
  reject: (reason?: unknown) => void
}

interface RequestCall {
  actor: string | undefined
  kind: string
  id: string
  query: Record<string, unknown>
  signal: AbortSignal
  deferred: Deferred<unknown>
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

function contextFor(actor: string) {
  return {
    actor_user_id: actor,
    assigned_role: 'admin',
    effective_role: 'admin',
    account_eligible: true,
    session_assurance: 'local_password_totp_current_epoch',
    capabilities: ['access_administrative_panel', 'list_users'],
    available_operations: [],
  }
}

function sessionManagementContext(actor: string, role: 'owner' | 'admin' = 'admin') {
  return {
    ...contextFor(actor),
    effective_role: role,
    capabilities: ['access_administrative_panel', 'revoke_third_party_sessions'],
    available_operations: ['revoke_session'],
  }
}

function usersPayload(email: string) {
  return {
    items: [{
      user_id: '00000000-0000-4000-8000-000000000003',
      email,
      assigned_role: 'user',
      status: 'active',
      email_verified: true,
    }],
    limit: 25,
    offset: 0,
    total: 1,
  }
}

function createHarness(initialActor = actorA) {
  states.clear()
  let idSequence = 0
  const calls: RequestCall[] = []
  const activeReads = new Set<(impact: { action: 'change_role' | 'suspend_account' | 'disable_account' | 'reactivate_account' | 'revoke_session' | 'send_password_recovery_email' | 'resend_email_verification', targetId: string } | undefined, phase: 'evict' | 'refresh') => boolean | Promise<void> | undefined>()
  let controller = new AbortController()
  const admin = {
    context: ref<unknown>(contextFor(initialActor)),
    admittedRoute: ref<string | null>('/admin/users'),
    revalidationPending: ref(false),
    revalidationInterrupted: ref(false),
    generation: ref(0),
    requests: new Map<string, Promise<unknown>>(),
    signal: () => controller.signal,
    read(kind: string, id: string, query: Record<string, unknown>, signal: AbortSignal) {
      const pending = deferred<unknown>()
      const context = admin.context.value as { actor_user_id?: string } | null
      calls.push({ actor: context?.actor_user_id, kind, id, query, signal, deferred: pending })
      return pending.promise
    },
    registerRead(invalidate: (impact: { action: 'change_role' | 'suspend_account' | 'disable_account' | 'reactivate_account' | 'revoke_session' | 'send_password_recovery_email' | 'resend_email_verification', targetId: string } | undefined, phase: 'evict' | 'refresh') => boolean | Promise<void> | undefined) {
      activeReads.add(invalidate)
      return () => activeReads.delete(invalidate)
    },
    async invalidateOperation(impact?: { action: 'change_role' | 'suspend_account' | 'disable_account' | 'reactivate_account' | 'revoke_session' | 'send_password_recovery_email' | 'resend_email_verification', targetId: string }) {
      const selected = [...activeReads].filter(invalidate => invalidate(impact, 'evict') === true)
      await Promise.all(selected.map(invalidate => invalidate(impact, 'refresh')))
    },
    clear() {
      admin.generation.value++
      controller.abort()
      controller = new AbortController()
      admin.admittedRoute.value = null
      admin.context.value = null
      admin.requests.clear()
      for (const key of states.keys()) {
        if (key.startsWith('admin-read:')) states.delete(key)
      }
    },
    markRevalidationInterrupted() {
      admin.revalidationInterrupted.value = true
    },
    clearRevalidationInterrupted() {
      admin.revalidationInterrupted.value = false
    },
  }
  activeApp = {
    $admin: admin,
    isHydrating: false,
    runWithContext: callback => callback(),
  }

  Object.assign(globalThis, {
    useNuxtApp: () => {
      if (!activeApp) throw new Error('No active Nuxt app fixture')
      return activeApp
    },
    useAuthSessionLoss: () => ({ handleSessionLoss: async () => {} }),
    useId: () => `admin-read-test-${++idSequence}`,
    useState: (key: string, initialize: () => unknown) => {
      let state = states.get(key)
      if (!state) {
        state = ref(initialize())
        states.set(key, state)
      }
      return state
    },
    ref,
    shallowRef,
    readonly,
    watch,
    computed,
    toValue,
    onScopeDispose,
    isConfirmedSessionLoss: () => false,
    createError: (input: { statusCode: number }) => Object.assign(new Error(), input),
    navigateTo: async () => {},
  })

  function mountUsers(query: unknown = {}) {
    const scope = effectScope()
    scopes.push(scope)
    let resource!: ReturnType<typeof useAdminUsers>
    scope.run(() => { resource = useAdminUsers(query as never) })
    return resource
  }

  function mountUser(id: string) {
    const scope = effectScope()
    scopes.push(scope)
    let resource!: ReturnType<typeof useAdminUser>
    scope.run(() => { resource = useAdminUser(id) })
    return resource
  }

  function mountManageableSessions(
    id: string | Ref<string>,
    { enabled, offset, server = false }: { enabled?: Ref<boolean>, offset?: Ref<number>, server?: boolean } = {},
  ) {
    const scope = effectScope()
    scopes.push(scope)
    const useManageableSessions = server ? useAdminManageableSessions : useClientManageableSessions
    let resource!: ReturnType<typeof useAdminManageableSessions>
    scope.run(() => { resource = useManageableSessions(id, () => ({ offset: offset?.value ?? 0, limit: 20 }), enabled) })
    return resource
  }

  return { admin, calls, mountUsers, mountUser, mountManageableSessions }
}

async function settle() {
  await nextTick()
  await new Promise<void>(resolve => setImmediate(resolve))
  await nextTick()
}

function accountResult(call: RequestCall, email: string) {
  assert.equal(call.kind, 'users')
  return usersPayload(email)
}

afterEach(() => {
  for (const scope of scopes.splice(0)) scope.stop()
  states.clear()
  activeApp = undefined
})

test('users requests carry server pagination and search and preserve the returned scope total', async () => {
  const harness = createHarness()
  const query = ref({ limit: 20, offset: 0, search: 'Synthetic_%' })
  const resource = harness.mountUsers(query)
  assert.deepEqual(harness.calls[0]?.query, query.value)
  harness.calls[0]?.deferred.resolve({ ...usersPayload('first@example.test'), limit: 20, total: 21 })
  await resource.ready
  assert.equal(resource.data.value?.total, 21)

  query.value = { ...query.value, offset: 20 }
  assert.equal(resource.pending.value, true)
  const pendingData = resource.data.value
  assert.equal(pendingData, null)
  assert.deepEqual(harness.calls[1]?.query, query.value)
  harness.calls[1]?.deferred.resolve({ ...usersPayload('last@example.test'), limit: 20, offset: 20, total: 21 })
  await settle()
  assert.equal(resource.data.value?.offset, 20)
  assert.equal(resource.data.value?.total, 21)
  assert.equal(resource.data.value?.items[0]?.email, 'last@example.test')
})

test('an interrupted review notice survives authority clearing until a deliberate new action', () => {
  const harness = createHarness()
  const adminContext = useAdminContext()

  adminContext.markRevalidationInterrupted()
  assert.equal(adminContext.revalidationInterrupted.value, true)

  harness.admin.clear()
  assert.equal(adminContext.context.value, null)
  assert.equal(adminContext.revalidationInterrupted.value, true)

  adminContext.clearRevalidationInterrupted()
  assert.equal(adminContext.revalidationInterrupted.value, false)
})

test('the current query stays pending when an older success arrives and only publishes the new result', async () => {
  const harness = createHarness()
  const query = ref({ search: 'older' })
  const resource = harness.mountUsers(query)
  const olderReady = resource.ready
  assert.equal(resource.pending.value, true)
  assert.equal(harness.calls.length, 1)

  query.value = { search: 'current' }
  assert.equal(harness.calls.length, 2)
  const older = harness.calls[0]!
  const current = harness.calls[1]!
  assert.equal(resource.pending.value, true)

  older.deferred.resolve(accountResult(older, 'stale@example.test'))
  await olderReady
  await settle()
  assert.equal(resource.data.value, null)
  assert.equal(resource.error.value, null)
  assert.equal(resource.pending.value, true)

  current.deferred.resolve(accountResult(current, 'current@example.test'))
  await settle()
  assert.deepEqual(resource.data.value, usersPayload('current@example.test'))
  assert.equal(resource.pending.value, false)
})

test('an older request error cannot replace the newer pending state or its data', async () => {
  const harness = createHarness()
  const query = ref({ search: 'older' })
  const resource = harness.mountUsers(query)
  const olderReady = resource.ready
  query.value = { search: 'current' }
  const older = harness.calls[0]!
  const current = harness.calls[1]!

  older.deferred.reject(Object.assign(new Error('stale upstream failure'), { statusCode: 502 }))
  await olderReady
  await settle()
  assert.equal(resource.data.value, null)
  assert.equal(resource.error.value, null)
  assert.equal(resource.pending.value, true)

  current.deferred.resolve(accountResult(current, 'current@example.test'))
  await settle()
  assert.deepEqual(resource.data.value, usersPayload('current@example.test'))
  assert.equal(resource.error.value, null)
  assert.equal(resource.pending.value, false)
})

test('the active request exposes its bounded failure status and clears pending', async () => {
  const harness = createHarness()
  const resource = harness.mountUsers()
  const ready = resource.ready
  const call = harness.calls[0]!
  call.deferred.reject(Object.assign(new Error('service unavailable'), { statusCode: 503 }))

  await ready
  assert.equal(resource.data.value, null)
  assert.equal(resource.error.value, 503)
  assert.equal(resource.pending.value, false)
})

test('identical in-flight reads deduplicate while each composable keeps its own snapshot', async () => {
  const harness = createHarness()
  const firstQuery = ref({ search: 'shared' })
  const first = harness.mountUsers(firstQuery)
  const second = harness.mountUsers({ search: 'shared' })
  assert.equal(harness.calls.length, 1)
  assert.equal(first.pending.value, true)
  assert.equal(second.pending.value, true)

  const call = harness.calls[0]!
  call.deferred.resolve(accountResult(call, 'shared@example.test'))
  await Promise.all([first.ready, second.ready])
  await settle()

  assert.deepEqual(first.data.value, usersPayload('shared@example.test'))
  assert.deepEqual(second.data.value, usersPayload('shared@example.test'))
  assert.equal(first.pending.value, false)
  assert.equal(second.pending.value, false)

  firstQuery.value = { search: 'first-only' }
  assert.equal(harness.calls.length, 2)
  assert.equal(first.data.value, null)
  assert.deepEqual(second.data.value, usersPayload('shared@example.test'))
  assert.equal(first.pending.value, true)
  assert.equal(second.pending.value, false)

  const firstOnlyCall = harness.calls[1]!
  firstOnlyCall.deferred.resolve(accountResult(firstOnlyCall, 'first-only@example.test'))
  await settle()
  assert.deepEqual(first.data.value, usersPayload('first-only@example.test'))
  assert.deepEqual(second.data.value, usersPayload('shared@example.test'))
  assert.equal(harness.admin.requests.size, 0)
})

test('a delayed result from the former actor cannot restore data after identity changes', async () => {
  const harness = createHarness(actorA)
  const resource = harness.mountUsers()
  const formerReady = resource.ready
  const formerActorCall = harness.calls[0]!
  assert.equal(formerActorCall.actor, actorA)

  harness.admin.context.value = contextFor(actorB)
  await nextTick()
  assert.equal(harness.calls.length, 2)
  const currentActorCall = harness.calls[1]!
  assert.equal(currentActorCall.actor, actorB)
  assert.equal(harness.admin.requests.size, 2)

  formerActorCall.deferred.resolve(accountResult(formerActorCall, 'former@example.test'))
  await formerReady
  await settle()
  assert.equal(resource.data.value, null)
  assert.equal(resource.error.value, null)
  assert.equal(resource.pending.value, true)

  currentActorCall.deferred.resolve(accountResult(currentActorCall, 'current@example.test'))
  await settle()
  assert.deepEqual(resource.data.value, usersPayload('current@example.test'))
  assert.equal(resource.pending.value, false)
})

test('a generation change invalidates a pending result and leaves it cleared when it completes', async () => {
  const harness = createHarness()
  const resource = harness.mountUsers()
  const ready = resource.ready
  const call = harness.calls[0]!
  assert.equal(resource.pending.value, true)

  harness.admin.generation.value++
  assert.equal(resource.data.value, null)
  assert.equal(resource.pending.value, false)

  call.deferred.resolve(accountResult(call, 'obsolete@example.test'))
  await ready
  await settle()
  assert.equal(resource.data.value, null)
  assert.equal(resource.error.value, null)
  assert.equal(resource.pending.value, false)
})

test('a known operation invalidates only observed dependencies for its target and stale reads stay cleared', async () => {
  const harness = createHarness()
  const affected = harness.mountUser(actorB)
  const unaffected = harness.mountUser('00000000-0000-4000-8000-000000000004')
  const stale = harness.calls[0]!
  const unaffectedCall = harness.calls[1]!

  const invalidation = harness.admin.invalidateOperation({ action: 'suspend_account', targetId: actorB })
  assert.equal(harness.calls.length, 3)
  assert.equal(harness.calls[2]!.kind, 'user')
  assert.equal(harness.calls[2]!.id, actorB)
  assert.equal(unaffected.pending.value, true)

  stale.deferred.resolve({ user_id: actorB })
  await settle()
  assert.equal(affected.data.value, null)
  unaffectedCall.deferred.resolve({ user_id: '00000000-0000-4000-8000-000000000004' })
  harness.calls[2]!.deferred.resolve({ user_id: actorB })
  await invalidation
  await settle()
  assert.equal((affected.data.value as { user_id?: string } | null)?.user_id, actorB)
  assert.equal((unaffected.data.value as { user_id?: string } | null)?.user_id, '00000000-0000-4000-8000-000000000004')
})

test('operation-ID-only reload refreshes active manageable-session reads without touching generation', async () => {
  const harness = createHarness()
  harness.admin.context.value = sessionManagementContext(actorA)
  const read = harness.mountManageableSessions(actorB)
  const first = harness.calls[0]!
  assert.equal(first.kind, 'manageableSessions')
  assert.equal(first.id, actorB)

  const invalidation = harness.admin.invalidateOperation()
  assert.equal(harness.admin.generation.value, 0)
  assert.equal(harness.calls.length, 2)
  assert.equal(harness.calls[1]!.kind, 'manageableSessions')

  first.deferred.resolve({ items: [{ management_id: 'session-1' }] })
  await settle()
  assert.equal(read.data.value, null)
  harness.calls[1]!.deferred.resolve({ items: [{ management_id: 'session-2' }] })
  await invalidation
  await settle()
  assert.equal((read.data.value as { items?: { management_id: string }[] } | null)?.items?.[0]?.management_id, 'session-2')
})

test('manageable sessions never request or serialize selectors during SSR', async () => {
  const harness = createHarness()
  harness.admin.context.value = sessionManagementContext(actorA)
  const read = harness.mountManageableSessions(actorB, { server: true })
  await read.ready
  assert.deepEqual(harness.calls, [])
  assert.equal(states.size, 0)
  assert.equal(read.data.value, null)
})

test('losing management capability immediately clears selectors for the same actor', async () => {
  const harness = createHarness()
  harness.admin.context.value = sessionManagementContext(actorA)
  const read = harness.mountManageableSessions(actorB)
  harness.calls[0]!.deferred.resolve({ items: [{ management_id: 'session-1' }] })
  await read.ready
  assert.equal(read.data.value?.items[0]?.management_id, 'session-1')
  assert.equal(states.size, 0)

  harness.admin.context.value = { ...sessionManagementContext(actorA), capabilities: [] }
  assert.equal(read.data.value, null)
  await settle()
  assert.equal(harness.calls.length, 1)
})

test('manageable-session actor role and offered operation both gate reads', async () => {
  for (const deniedContext of [
    { ...sessionManagementContext(actorA), effective_role: 'support' },
    { ...sessionManagementContext(actorA), available_operations: [] },
  ]) {
    const harness = createHarness()
    harness.admin.context.value = deniedContext
    const read = harness.mountManageableSessions(actorB)
    await read.ready
    assert.deepEqual(harness.calls, [])
    assert.equal(read.data.value, null)
  }
})

test('disabled manageable-session reads do not fetch until enabled and clear on disable', async () => {
  const harness = createHarness()
  harness.admin.context.value = sessionManagementContext(actorA, 'owner')
  const enabled = ref(false)
  const read = harness.mountManageableSessions(actorB, { enabled })
  await read.ready
  assert.equal(harness.calls.length, 0)

  enabled.value = true
  assert.equal(harness.calls.length, 1)
  enabled.value = false
  harness.calls[0]!.deferred.resolve({ items: [{ management_id: 'late-session' }] })
  await settle()
  assert.equal(read.data.value, null)
  assert.equal(harness.calls.length, 1)
})

test('manageable-session pagination remains scoped to its target and ignores late results', async () => {
  const harness = createHarness()
  harness.admin.context.value = sessionManagementContext(actorA, 'owner')
  const anotherTarget = '00000000-0000-4000-8000-000000000003'
  const target = ref(actorB)
  const offset = ref(0)
  const read = harness.mountManageableSessions(target, { offset })
  offset.value = 20
  target.value = anotherTarget
  assert.deepEqual(harness.calls.map(call => [call.id, call.query]), [
    [actorB, { limit: 20, offset: 0 }],
    [actorB, { limit: 20, offset: 20 }],
    [anotherTarget, { limit: 20, offset: 20 }],
  ])

  harness.calls[1]!.deferred.resolve({ items: [{ management_id: 'late-other-target' }] })
  harness.calls[2]!.deferred.resolve({ items: [{ management_id: 'current-page' }] })
  await settle()
  assert.equal(read.data.value?.items[0]?.management_id, 'current-page')
  harness.calls[0]!.deferred.resolve({ items: [{ management_id: 'late-first-page' }] })
  await read.ready
  assert.equal(read.data.value?.items[0]?.management_id, 'current-page')
})

test('selected shared-key owners evict before refresh so the active reads keep deduplication', async () => {
  const harness = createHarness()
  const first = harness.mountUser(actorB)
  const second = harness.mountUser(actorB)
  assert.equal(harness.calls.length, 1)

  const invalidation = harness.admin.invalidateOperation({ action: 'disable_account', targetId: actorB })
  assert.equal(harness.calls.length, 2)
  harness.calls[1]!.deferred.resolve({ user_id: actorB })
  await invalidation
  assert.equal(first.data.value, second.data.value)
})

test('same-actor context refresh preserves resource snapshots without blanket reads', async () => {
  const harness = createHarness()
  const resource = harness.mountUser(actorB)
  harness.calls[0]!.deferred.resolve({ user_id: actorB })
  await settle()
  assert.equal((resource.data.value as { user_id?: string } | null)?.user_id, actorB)

  harness.admin.context.value = { ...contextFor(actorA), available_operations: [] }
  await settle()
  assert.equal(harness.calls.length, 1)
  assert.equal((resource.data.value as { user_id?: string } | null)?.user_id, actorB)
})
