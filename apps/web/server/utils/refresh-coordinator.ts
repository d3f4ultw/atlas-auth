import { createHmac } from 'node:crypto'
import type { H3Event } from 'h3'
import type { AuthSession } from './authserver'
import { getRequiredServerSecret } from './server-secret'

type ServerError = Error & {
  statusCode: number
  statusMessage: string
  data?: Record<string, unknown>
}

function createServerError(options: {
  statusCode: number
  statusMessage: string
  data?: Record<string, unknown>
}): ServerError {
  const error = new Error(options.statusMessage) as ServerError
  error.statusCode = options.statusCode
  error.statusMessage = options.statusMessage
  error.data = options.data
  return error
}

export const COMPLETED_REFRESH_GRACE_MS = 2_000
export const REFRESH_IN_FLIGHT_TIMEOUT_MS = 10_000
export const MAX_REFRESH_COORDINATOR_ENTRIES = 256

export interface RefreshedTokens {
  accessToken: string
  refreshToken: string
}

type TimerHandle = ReturnType<typeof setTimeout> | number

type RefreshUpstream = (
  event: H3Event,
  refreshToken: string,
  signal: AbortSignal,
) => Promise<RefreshedTokens>

interface RefreshEntry {
  readonly key: string
  promise: Promise<RefreshedTokens>
  readonly startedAt: number
  state: 'pending' | 'completed'
  settledAt?: number
  graceUntil?: number
  result?: RefreshedTokens
  timeoutHandle?: TimerHandle
  graceHandle?: TimerHandle
}

interface RefreshCoordinatorOptions {
  readonly refreshUpstream: RefreshUpstream
  readonly getCoordinationKey?: (refreshToken: string) => string
  readonly now?: () => number
  readonly setTimeoutFn?: (callback: () => void, delay: number) => TimerHandle
  readonly clearTimeoutFn?: (handle: TimerHandle) => void
  readonly graceMs?: number
  readonly timeoutMs?: number
  readonly maxEntries?: number
}

export interface RefreshCoordinator {
  refresh(event: H3Event, session: AuthSession): Promise<RefreshedTokens>
}

function transientRefreshError() {
  return createServerError({
    statusCode: 503,
    statusMessage: 'NETWORK_ERROR',
  })
}

function isAbortError(error: unknown): boolean {
  return Boolean(
    error
    && typeof error === 'object'
    && 'name' in error
    && (error as { name?: unknown }).name === 'AbortError',
  )
}

export function createRefreshCoordinationKey(refreshToken: string, secret: string): string {
  const normalizedSecret = secret.trim()
  if (!normalizedSecret || !refreshToken) {
    throw createServerError({
      statusCode: 500,
      statusMessage: 'SERVER_ERROR',
    })
  }

  const digest = createHmac('sha256', normalizedSecret)
    .update(refreshToken, 'utf8')
    .digest('hex')

  return `refresh:v1:${digest}`
}

export function getRefreshCoordinationKey(refreshToken: string): string {
  return createRefreshCoordinationKey(refreshToken, getRequiredServerSecret())
}

export function createRefreshCoordinator(options: RefreshCoordinatorOptions): RefreshCoordinator {
  const entries = new Map<string, RefreshEntry>()
  const now = options.now ?? (() => performance.now())
  const setTimeoutFn = options.setTimeoutFn ?? setTimeout
  const clearTimeoutFn = options.clearTimeoutFn ?? clearTimeout
  const graceMs = options.graceMs ?? COMPLETED_REFRESH_GRACE_MS
  const timeoutMs = options.timeoutMs ?? REFRESH_IN_FLIGHT_TIMEOUT_MS
  const maxEntries = options.maxEntries ?? MAX_REFRESH_COORDINATOR_ENTRIES
  const getCoordinationKey = options.getCoordinationKey ?? getRefreshCoordinationKey

  function removeEntry(key: string, entry: RefreshEntry): boolean {
    if (entries.get(key) !== entry) return false

    entries.delete(key)
    if (entry.timeoutHandle !== undefined) {
      clearTimeoutFn(entry.timeoutHandle)
      entry.timeoutHandle = undefined
    }
    if (entry.graceHandle !== undefined) {
      clearTimeoutFn(entry.graceHandle)
      entry.graceHandle = undefined
    }
    return true
  }

  function purgeExpiredEntries(currentTime: number): void {
    for (const [key, entry] of entries) {
      if (
        entry.state === 'completed'
        && entry.graceUntil !== undefined
        && currentTime >= entry.graceUntil
      ) {
        removeEntry(key, entry)
      }
    }
  }

  function completeEntry(key: string, entry: RefreshEntry, tokens: RefreshedTokens): void {
    if (entries.get(key) !== entry || entry.state !== 'pending') return

    if (entry.timeoutHandle !== undefined) {
      clearTimeoutFn(entry.timeoutHandle)
      entry.timeoutHandle = undefined
    }

    const completedAt = now()
    entry.state = 'completed'
    entry.settledAt = completedAt
    entry.graceUntil = completedAt + graceMs
    entry.result = tokens

    entry.graceHandle = setTimeoutFn(() => {
      // The identity check is required: this callback may run after a new
      // entry with the same key has already replaced the old one.
      if (entries.get(key) === entry) {
        entries.delete(key)
      }
      entry.graceHandle = undefined
    }, graceMs)
  }

  function failEntry(key: string, entry: RefreshEntry): void {
    removeEntry(key, entry)
  }

  function refresh(event: H3Event, session: AuthSession): Promise<RefreshedTokens> {
    const key = getCoordinationKey(session.refreshToken)
    const currentTime = now()
    purgeExpiredEntries(currentTime)

    const existing = entries.get(key)
    if (existing) {
      if (existing.state === 'pending') {
        return existing.promise
      }

      if (
        existing.result
        && existing.graceUntil !== undefined
        && currentTime < existing.graceUntil
      ) {
        // This is deliberately non-renewable. Do not touch graceUntil,
        // settledAt, or the grace timer on a completed-result hit.
        return existing.promise
      }

      // At or after the absolute boundary, R0 must go back to AuthServer.
      removeEntry(key, existing)
    }

    if (entries.size >= maxEntries) {
      // Never bypass the coordinator when capacity is exhausted.
      return Promise.reject(transientRefreshError())
    }

    const controller = new AbortController()
    let timedOut = false

    const upstreamPromise = Promise.resolve().then(() =>
      options.refreshUpstream(event, session.refreshToken, controller.signal),
    )

    const entry: RefreshEntry = {
      key,
      promise: new Promise<RefreshedTokens>(() => {}),
      startedAt: currentTime,
      state: 'pending',
    }

    const sharedPromise = upstreamPromise.then(
      (tokens) => {
        completeEntry(key, entry, tokens)
        return tokens
      },
      (error: unknown) => {
        failEntry(key, entry)
        if (timedOut || isAbortError(error)) {
          throw transientRefreshError()
        }
        throw error
      },
    )

    entry.promise = sharedPromise
    entries.set(key, entry)

    entry.timeoutHandle = setTimeoutFn(() => {
      if (entries.get(key) !== entry || entry.state !== 'pending') return
      timedOut = true
      controller.abort()
    }, timeoutMs)

    return sharedPromise
  }

  return { refresh }
}

async function refreshFromAuthServer(
  event: H3Event,
  refreshToken: string,
  signal: AbortSignal,
): Promise<RefreshedTokens> {
  const [{ AuthErrorCode, callAuthServer }, { isTokenResponse }] = await Promise.all([
    import('./auth-client'),
    import('./auth-validators'),
  ])

  const response = await callAuthServer(event, '/auth/refresh', {
    method: 'POST',
    body: { refresh_token: refreshToken },
    signal,
    validate: isTokenResponse,
  })

  if (!response) {
    throw createError({
      statusCode: 502,
      statusMessage: AuthErrorCode.SERVER_ERROR,
    })
  }

  return {
    accessToken: response.access_token,
    refreshToken: response.refresh_token,
  }
}

const productionRefreshCoordinator = createRefreshCoordinator({
  refreshUpstream: refreshFromAuthServer,
})

export function coordinateRefresh(
  event: H3Event,
  session: AuthSession,
): Promise<RefreshedTokens> {
  return productionRefreshCoordinator.refresh(event, session)
}
