import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { H3Event } from 'h3'
import {
  createRefreshCoordinationKey,
  createRefreshCoordinator,
  type RefreshedTokens,
} from '../../server/utils/refresh-coordinator'
import { getRequiredServerSecret } from '../../server/utils/server-secret'

const TEST_SECRET = 'refresh-coordination-test-secret'
const event: H3Event = Object.create(null)

interface SessionFixture {
  id: string
  email: string
  accessToken: string
  refreshToken: string
}

function session(refreshToken: string): SessionFixture {
  return {
    id: 'user-1',
    email: 'test@example.test',
    accessToken: 'expired-access-token',
    refreshToken,
  }
}

function keyFor(refreshToken: string): string {
  return createRefreshCoordinationKey(refreshToken, TEST_SECRET)
}

function tokens(generation: string): RefreshedTokens {
  return {
    accessToken: `access-${generation}`,
    refreshToken: `refresh-${generation}`,
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise
    reject = rejectPromise
  })
  return { promise, resolve, reject }
}

interface FakeTimer {
  readonly id: number
  readonly delay: number
  readonly callback: () => void
  cleared: boolean
}

function fakeTimers() {
  let nextId = 0
  const timers: FakeTimer[] = []

  const setTimeoutFn = (callback: () => void, delay: number) => {
    const timer: FakeTimer = {
      id: ++nextId,
      delay,
      callback,
      cleared: false,
    }
    timers.push(timer)
    return timer.id as unknown as ReturnType<typeof setTimeout>
  }

  const clearTimeoutFn = (handle: ReturnType<typeof setTimeout> | number) => {
    const timer = timers.find(candidate => candidate.id === (handle as unknown as number))
    if (timer) timer.cleared = true
  }

  return { timers, setTimeoutFn, clearTimeoutFn }
}

function makeCoordinator(
  refreshUpstream: Parameters<typeof createRefreshCoordinator>[0]['refreshUpstream'],
  options: Partial<Parameters<typeof createRefreshCoordinator>[0]> = {},
) {
  return createRefreshCoordinator({
    refreshUpstream,
    getCoordinationKey: keyFor,
    ...options,
  })
}

test('R0 and R1 use different HMAC coordination keys and independent entries', async () => {
  const r0 = 'R0-refresh-token'
  const r1 = 'R1-rotated-refresh-token'
  assert.notEqual(keyFor(r0), keyFor(r1))

  const pendingR0 = deferred<RefreshedTokens>()
  const pendingR1 = deferred<RefreshedTokens>()
  let upstreamCalls = 0
  const coordinator = makeCoordinator(async (_event, refreshToken) => {
    upstreamCalls++
    return refreshToken === r0 ? pendingR0.promise : pendingR1.promise
  })

  const r0Promise = coordinator.refresh(event, session(r0))
  const r1Promise = coordinator.refresh(event, session(r1))
  await Promise.resolve()

  assert.equal(upstreamCalls, 2)
  pendingR0.resolve(tokens('1'))
  pendingR1.resolve(tokens('2'))
  assert.deepEqual(await r0Promise, tokens('1'))
  assert.deepEqual(await r1Promise, tokens('2'))
})

test('same R0 during pending is single-flight and all waiters share one result', async () => {
  const pending = deferred<RefreshedTokens>()
  let upstreamCalls = 0
  const coordinator = makeCoordinator(async () => {
    upstreamCalls++
    return pending.promise
  })

  const first = coordinator.refresh(event, session('R0'))
  const second = coordinator.refresh(event, session('R0'))
  await Promise.resolve()
  assert.equal(upstreamCalls, 1)

  pending.resolve(tokens('1'))
  assert.deepEqual(await first, tokens('1'))
  assert.deepEqual(await second, tokens('1'))
})

test('same R0 after completion within grace reuses A1/R1 without sliding expiration', async () => {
  let currentTime = 0
  let upstreamCalls = 0
  const timers = fakeTimers()
  const coordinator = makeCoordinator(async () => {
    upstreamCalls++
    return tokens('1')
  }, {
    now: () => currentTime,
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  })

  assert.deepEqual(await coordinator.refresh(event, session('R0')), tokens('1'))
  currentTime = 1_999
  assert.deepEqual(await coordinator.refresh(event, session('R0')), tokens('1'))
  currentTime = 2_000
  assert.deepEqual(await coordinator.refresh(event, session('R0')), tokens('1'))

  assert.equal(upstreamCalls, 2)
  assert.equal(
    timers.timers.filter(timer => timer.delay === 2_000).length,
    2,
    'the first grace timer was not restarted by a hit',
  )
})

test('at graceUntil the old token leaves completed grace and reaches AuthServer normally', async () => {
  let currentTime = 0
  let upstreamCalls = 0
  const coordinator = makeCoordinator(async () => {
    upstreamCalls++
    return tokens(String(upstreamCalls))
  }, { now: () => currentTime })

  assert.deepEqual(await coordinator.refresh(event, session('R0')), tokens('1'))
  currentTime = 2_000
  assert.deepEqual(await coordinator.refresh(event, session('R0')), tokens('2'))
  assert.equal(upstreamCalls, 2)
})

test('stale grace timer cannot delete a newer entry with the same key', async () => {
  let currentTime = 0
  let upstreamCalls = 0
  const pendingReplacement = deferred<RefreshedTokens>()
  const timers = fakeTimers()
  const coordinator = makeCoordinator(async () => {
    upstreamCalls++
    return upstreamCalls === 1 ? tokens('1') : pendingReplacement.promise
  }, {
    now: () => currentTime,
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  })

  await coordinator.refresh(event, session('R0'))
  const oldGraceTimer = timers.timers.find(timer => timer.delay === 2_000)
  assert.ok(oldGraceTimer)

  currentTime = 2_000
  const replacement = coordinator.refresh(event, session('R0'))
  await Promise.resolve()
  assert.equal(upstreamCalls, 2)

  // Simulate a timer callback that was already queued before clearTimeout.
  oldGraceTimer.callback()
  const sameReplacement = coordinator.refresh(event, session('R0'))
  assert.equal(upstreamCalls, 2)

  pendingReplacement.resolve(tokens('2'))
  assert.deepEqual(await replacement, tokens('2'))
  assert.deepEqual(await sameReplacement, tokens('2'))
})

test('timeout aborts the upstream request, shares one transient failure, and cleans the entry', async () => {
  const timers = fakeTimers()
  let upstreamCalls = 0
  let aborts = 0
  const coordinator = makeCoordinator((_event, _refreshToken, signal) => {
    upstreamCalls++
    if (upstreamCalls > 1) return Promise.resolve(tokens('after-timeout'))
    return new Promise<RefreshedTokens>((_resolve, reject) => {
      signal.addEventListener('abort', () => {
        aborts++
        reject(new DOMException('aborted', 'AbortError'))
      }, { once: true })
    })
  }, {
    setTimeoutFn: timers.setTimeoutFn,
    clearTimeoutFn: timers.clearTimeoutFn,
  })

  const first = coordinator.refresh(event, session('R0'))
  const second = coordinator.refresh(event, session('R0'))
  await Promise.resolve()
  const timeoutTimer = timers.timers.find(timer => timer.delay === 10_000)
  assert.ok(timeoutTimer)
  timeoutTimer.callback()

  await assert.rejects(first, (error: { statusMessage?: string }) => error.statusMessage === 'NETWORK_ERROR')
  await assert.rejects(second, (error: { statusMessage?: string }) => error.statusMessage === 'NETWORK_ERROR')
  assert.equal(upstreamCalls, 1)
  assert.equal(aborts, 1)

  const afterTimeout = coordinator.refresh(event, session('R0'))
  await Promise.resolve()
  assert.equal(upstreamCalls, 2)
  // A new entry is allowed after the failed entry was cleaned up; no direct
  // refresh bypass exists because this call still enters the coordinator.
  assert.deepEqual(await afterTimeout, tokens('after-timeout'))
})

test('capacity returns a transient error without a direct-refresh fallback', async () => {
  const pending = deferred<RefreshedTokens>()
  let upstreamCalls = 0
  const coordinator = makeCoordinator(async () => {
    upstreamCalls++
    return pending.promise
  }, { maxEntries: 2 })

  const first = coordinator.refresh(event, session('R0'))
  const second = coordinator.refresh(event, session('R1'))
  await Promise.resolve()
  const rejected = coordinator.refresh(event, session('R2'))
  await assert.rejects(rejected, (error: { statusMessage?: string }) => error.statusMessage === 'NETWORK_ERROR')
  assert.equal(upstreamCalls, 2)

  pending.resolve(tokens('ok'))
  await Promise.all([first, second])
})

test('missing NUXT_SECRET fails closed before HMAC calculation', () => {
  const previous = process.env.NUXT_SECRET
  delete process.env.NUXT_SECRET
  try {
    assert.throws(() => getRequiredServerSecret(), (error: { statusMessage?: string }) =>
      error.statusMessage === 'SERVER_ERROR')
    assert.throws(() => createRefreshCoordinationKey('R0', ''), (error: { statusMessage?: string }) =>
      error.statusMessage === 'SERVER_ERROR')
  }
  finally {
    if (previous === undefined) delete process.env.NUXT_SECRET
    else process.env.NUXT_SECRET = previous
  }
})
