import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import { computed, effectScope, nextTick, onScopeDispose, readonly, ref, toValue, watch, type EffectScope } from 'vue'
import { useAdminUsers } from '../../composables/useAdminContext'

const actorA = '00000000-0000-4000-8000-000000000001'
const actorB = '00000000-0000-4000-8000-000000000002'
const scopes: EffectScope[] = []
const states = new Map<string, { value: unknown }>()
let activeApp: { $admin: AdminState, isHydrating: boolean, runWithContext: <T>(callback: () => T) => T } | undefined

interface AdminState {
  context: ReturnType<typeof ref<unknown>>
  admittedRoute: ReturnType<typeof ref<string | null>>
  generation: ReturnType<typeof ref<number>>
  requests: Map<string, Promise<unknown>>
  signal: () => AbortSignal
  read: (kind: string, id: string, query: Record<string, unknown>, signal: AbortSignal) => Promise<unknown>
  clear: () => void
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
  let controller = new AbortController()
  const admin = {
    context: ref<unknown>(contextFor(initialActor)),
    admittedRoute: ref<string | null>('/admin/users'),
    generation: ref(0),
    requests: new Map<string, Promise<unknown>>(),
    signal: () => controller.signal,
    read(kind: string, id: string, query: Record<string, unknown>, signal: AbortSignal) {
      const pending = deferred<unknown>()
      const context = admin.context.value as { actor_user_id?: string } | null
      calls.push({ actor: context?.actor_user_id, kind, id, query, signal, deferred: pending })
      return pending.promise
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

  return { admin, calls, mountUsers }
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
