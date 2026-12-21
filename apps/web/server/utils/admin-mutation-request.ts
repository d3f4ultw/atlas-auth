import { getRequestHeader, setResponseHeader, setResponseStatus, type H3Event } from 'h3'
import { useRuntimeConfig } from '#imports'
import { AdminMutationFailure } from './admin-mutation-client'
import { parseAdminMutationIntent, type AdminMutationIntent } from './admin-mutation-contract'

const BODY_LIMIT = 8192
const BODY_TIMEOUT_MS = 3000
const PRIVATE_REQUEST_HEADERS = [
  'authorization', 'proxy-authorization', 'x-auth-client-ip',
]

function invalidRequest(): never {
  throw new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')
}

function webUrl(value: string | undefined): URL | null {
  if (!value || !/^https?:\/\//i.test(value) || value.includes('\\')
    || Array.from(value).some(character => character <= ' ' || character === '\u007f')) return null
  try {
    const url = new URL(value)
    return (url.protocol === 'http:' || url.protocol === 'https:')
      && !url.username && !url.password ? url : null
  } catch {
    return null
  }
}

function requireAdminOrigin(event: H3Event) {
  const allowed = webUrl(useRuntimeConfig(event).public.webUrl)
  const origin = getRequestHeader(event, 'origin')
  const candidate = webUrl(origin ?? getRequestHeader(event, 'referer'))
  if (!allowed || !candidate || candidate.origin !== allowed.origin
    || (origin !== undefined && origin !== candidate.origin)) {
    throw new AdminMutationFailure(403, 'ADMIN_FORBIDDEN')
  }
}

function requestTarget(event: H3Event): string {
  return event.node.req.url ?? event.path ?? ''
}

function rawQuery(event: H3Event): string | undefined {
  const target = requestTarget(event)
  const separator = target.indexOf('?')
  if (separator === -1) return undefined
  const value = target.slice(separator + 1)
  if (value.includes('#')) invalidRequest()
  return value
}

export function readAdminLifecycleVersion(event: H3Event): 2 | undefined {
  const query = rawQuery(event)
  if (query === undefined) return undefined
  if (query !== 'version=2') invalidRequest()
  return 2
}

export async function readAdminBodylessLifecycleRequest(event: H3Event): Promise<2> {
  requireAdminOrigin(event)
  const version = readAdminLifecycleVersion(event)
  if (version !== 2 || event.method !== 'POST'
    || getRequestHeader(event, 'content-type') !== undefined
    || getRequestHeader(event, 'content-encoding') !== undefined
    || getRequestHeader(event, 'transfer-encoding') !== undefined
    || (getRequestHeader(event, 'content-length') ?? '0') !== '0'
    || PRIVATE_REQUEST_HEADERS.some(name => getRequestHeader(event, name) !== undefined)) {
    invalidRequest()
  }

  const reader = event.node.req.iterator({ destroyOnReturn: false })
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')), BODY_TIMEOUT_MS)
  })
  try {
    while (true) {
      const next = await Promise.race([reader.next(), deadline])
      if (next.done) break
      if (Buffer.from(next.value).byteLength > 0) invalidRequest()
    }
  } catch {
    return invalidRequest()
  } finally {
    clearTimeout(timer)
    void reader.return?.().catch(() => {})
  }
  return 2
}

function rejectAmbiguousJson(json: string): unknown {
  const value: unknown = JSON.parse(json)
  const containers: Array<Set<string> | null> = []
  // Parse the grammar first, then inspect decoded object keys within each object
  for (const [token] of json.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}[\]]/gs)) {
    if (token === '{' || token === '[') containers.push(token === '{' ? new Set() : null)
    else if (token === '}' || token === ']') containers.pop()
    else if (token.endsWith(':')) {
      const keys = containers.at(-1)
      const key: string = JSON.parse(token.slice(0, -1))
      if (!keys || keys.has(key)) invalidRequest()
      keys.add(key)
    }
  }
  return value
}

async function readBoundedAdminJson(event: H3Event): Promise<unknown> {
  const declaredSize = getRequestHeader(event, 'content-length')
  if (declaredSize !== undefined && (!/^\d+$/.test(declaredSize) || Number(declaredSize) > BODY_LIMIT)) {
    invalidRequest()
  }

  const reader = event.node.req.iterator({ destroyOnReturn: false })
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')), BODY_TIMEOUT_MS)
  })
  const chunks: Buffer[] = []
  let size = 0
  try {
    while (true) {
      const next = await Promise.race([reader.next(), deadline])
      if (next.done) break
      const chunk = Buffer.from(next.value)
      size += chunk.byteLength
      if (size > BODY_LIMIT) invalidRequest()
      chunks.push(chunk)
    }
    return rejectAmbiguousJson(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size)))
  } catch {
    return invalidRequest()
  } finally {
    clearTimeout(timer)
    void reader.return?.().catch(() => {})
  }
}

export async function readAdminMutationBody<T>(
  event: H3Event,
  method: 'POST' | 'PATCH',
  parse: (body: unknown) => T | null,
): Promise<T> {
  requireAdminOrigin(event)
  const contentType = getRequestHeader(event, 'content-type')?.split(';', 1)[0]?.trim().toLowerCase()
  const encoding = getRequestHeader(event, 'content-encoding')
  if (event.method !== method
    || contentType !== 'application/json'
    || (encoding !== undefined && encoding.toLowerCase() !== 'identity')
    || PRIVATE_REQUEST_HEADERS.some(
      name => getRequestHeader(event, name) !== undefined,
    )) invalidRequest()

  const value = parse(await readBoundedAdminJson(event))
  if (value === null) invalidRequest()
  return value
}

export function readAdminMutationIntent(event: H3Event): Promise<AdminMutationIntent> {
  return readAdminMutationBody(event, 'POST', parseAdminMutationIntent)
}

export async function adminMutationResponse<T>(event: H3Event, handle: () => Promise<T>) {
  setResponseHeader(event, 'Cache-Control', 'private, no-store')
  try {
    return await handle()
  } catch (error) {
    const failure = error instanceof AdminMutationFailure
      ? error
      : new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE')
    setResponseStatus(event, failure.status, failure.code)
    if (failure.retryAfter) setResponseHeader(event, 'Retry-After', failure.retryAfter)
    return {
      statusCode: failure.status,
      statusMessage: failure.code,
      ...(failure.code === 'ADMIN_OUTCOME_UNKNOWN' && failure.operationId
        ? { operation_id: failure.operationId }
        : {}),
    }
  }
}
