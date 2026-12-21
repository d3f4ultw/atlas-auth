import {
  createError, defineEventHandler, getRequestHeader, getRouterParam,
  setResponseHeader, setResponseStatus, type H3Event,
} from 'h3'
import { adminReadChecks, isAdminUuid } from './admin-read-contract'
import { AuthErrorCode, callAuthServer } from './auth-client'
import { buildAuthServerHeaders } from './auth-client-headers'
import { fetchAuthServer } from './authserver-transport'
import { buildAuthServerUrl, clearBffSession, requireSession } from './authserver'
import { getCanonicalClientIp } from './client-ip-request'
import { getH3ErrorMessage } from './errors'
import { normalizeAdminSearch } from '../../utils/admin-search'
import { withTokenRefresh } from './withTokenRefresh'
import { isUserObject } from './auth-validators'
import {
  isAdminOperationId,
  parseAdminOperationStatus,
  parseVersionedAdminOperationStatus,
} from '../../shared/utils/admin-operation-status'

type Read = keyof typeof adminReadChecks | 'operation'
class ReadFailure extends Error {
  constructor(readonly status: number, readonly code: string) {
    super(code)
  }
}

function invalid(): never {
  throw new ReadFailure(400, 'ADMIN_INVALID_REQUEST')
}

function requestTarget(event: H3Event): string {
  return event.node.req.url ?? event.path ?? ''
}

function rawQuery(event: H3Event): string | undefined {
  const target = requestTarget(event)
  const separator = target.indexOf('?')
  if (separator === -1) return undefined
  const value = target.slice(separator + 1)
  if (value.includes('#')) invalid()
  return value
}

function isOperationTimestamp(value: string): boolean {
  return /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(value)
    && Number.isFinite(Date.parse(value))
    && new Date(value).toISOString().slice(0, 19) === value.slice(0, 19)
}

function operationLedgerPath(event: H3Event): string {
  const raw = rawQuery(event)
  if (raw === undefined) invalid()
  const incoming = new URLSearchParams(raw)
  const values = new Map<string, string>()
  for (const [key, value] of incoming) {
    if (values.has(key) || !['version', 'view', 'limit', 'after_registered_at', 'after_operation_id'].includes(key)) invalid()
    values.set(key, value)
  }
  if (values.get('version') !== '2') invalid()
  const view = values.get('view')
  if (view !== undefined && view !== 'recovery') invalid()
  const limit = values.get('limit')
  if (limit !== undefined && (!/^(?:[1-9]|[1-9]\d|100)$/.test(limit))) invalid()
  const registeredAt = values.get('after_registered_at')
  const operationId = values.get('after_operation_id')
  if ((registeredAt === undefined) !== (operationId === undefined)
    || (registeredAt !== undefined && !isOperationTimestamp(registeredAt))
    || (operationId !== undefined && !isAdminOperationId(operationId))) invalid()

  const query = new URLSearchParams([['version', '2']])
  if (view !== undefined) query.set('view', view)
  if (limit !== undefined) query.set('limit', limit)
  if (registeredAt !== undefined) query.set('after_registered_at', registeredAt)
  if (operationId !== undefined) query.set('after_operation_id', operationId)
  return '/admin/operations?' + query.toString()
}

function readPath(event: H3Event, read: Read) {
  if (event.method !== 'GET' || getRequestHeader(event, 'authorization') !== undefined
    || getRequestHeader(event, 'transfer-encoding') !== undefined
    || (getRequestHeader(event, 'content-length') ?? '0') !== '0') invalid()

  const id = getRouterParam(event, 'id')
  let path = '/admin/' + read
  if (read === 'operation') {
    const operationId = getRouterParam(event, 'operationId')
    if (!isAdminOperationId(operationId)) invalid()
    const query = rawQuery(event)
    if (query !== undefined && query !== 'version=2') invalid()
    return '/admin/operations/' + operationId + (query === undefined ? '' : '?version=2')
  }
  if (read === 'operationLedger') {
    return operationLedgerPath(event)
  }
  if (read === 'user' || read === 'sessions' || read === 'manageableSessions') {
    if (!isAdminUuid(id)) invalid()
    path = '/admin/users/' + id + (read === 'sessions' ? '/sessions'
      : read === 'manageableSessions' ? '/manageable-sessions' : '')
  }

  const query = new URLSearchParams()
  const start = event.path.indexOf('?')
  if (start === -1) return path
  for (const [key, value] of new URLSearchParams(event.path.slice(start + 1))) {
    if (query.has(key) || read === 'context' || read === 'user') invalid()
    if (key === 'limit' || key === 'offset') {
      if (!/^\d{1,6}$/.test(value)) invalid()
      const number = Number(value)
      if (key === 'limit' ? number < 1 || number > (read === 'users' ? 100 : 50) : number > 100000) invalid()
    } else if (key === 'search' && read === 'users') {
      const normalized = normalizeAdminSearch(value)
      if ([...normalized].length > 254 || value.includes('\0')) invalid()
      query.set(key, normalized)
      continue
    } else if (key !== 'target_user_id' || read !== 'audit' || !isAdminUuid(value)) invalid()
    query.set(key, value)
  }
  return query.size ? path + '?' + query.toString() : path
}

const failures = new Map([
  ['ADMIN_INVALID_REQUEST', 400], ['ADMIN_FORBIDDEN', 403],
  ['ADMIN_ASSURANCE_REQUIRED', 403], ['ADMIN_TARGET_NOT_FOUND', 404],
  ['ADMIN_SERVICE_UNAVAILABLE', 503], ['ADMIN_INTERNAL_ERROR', 500],
])

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

// Administrative errors have a different envelope from ordinary /auth calls
async function requestRead(event: H3Event, path: string, read: Read, token: string, actor: string) {
  if (read !== 'context') {
    const identity = await callAuthServer(event, '/auth/me', { token, validate: isUserObject })
    if (identity.id !== actor) {
      throw createError({ statusCode: 401, statusMessage: AuthErrorCode.SESSION_REVOKED })
    }
  }

  const response = await fetchAuthServer(buildAuthServerUrl(path), {
    headers: buildAuthServerHeaders({ token }, getCanonicalClientIp(event).value),
    cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000),
  })
  const envelope: unknown = await response.json().catch(() => null)
  const malformed = new ReadFailure(502, 'ADMIN_SERVICE_UNAVAILABLE')
  if (!record(envelope)) throw malformed
  if (envelope.status === 'error' && record(envelope.error)) {
    const code = envelope.error.code
    if (response.status === 401) {
      if (code === 'SESSION_EXPIRED') {
        throw createError({ statusCode: 401, statusMessage: AuthErrorCode.ACCESS_TOKEN_EXPIRED })
      }
      if (code === 'SESSION_REVOKED' || code === 'AUTH_REQUIRED') {
        throw createError({ statusCode: 401, statusMessage: AuthErrorCode.SESSION_REVOKED })
      }
    }
    if (typeof code === 'string' && failures.get(code) === response.status) {
      throw new ReadFailure(response.status, code)
    }
    throw malformed
  }

  const data = envelope.data
  if (response.status !== 200 || envelope.status !== 'ok' || Object.keys(envelope).length !== 2
    || !record(data)) throw malformed
  if (read === 'operation') {
    const expectedId = getRouterParam(event, 'operationId')?.toLowerCase() ?? ''
    const parser = path.endsWith('?version=2') ? parseVersionedAdminOperationStatus : parseAdminOperationStatus
    const status = parser(data, expectedId)
    if (!status) throw malformed
    return status
  }
  if (!adminReadChecks[read](data)) throw malformed
  if (read === 'operationLedger' && !new URLSearchParams(path.split('?')[1]).has('view')
    && Array.isArray(data.items) && data.items.some(item => record(item) && item.status !== 'registered')) throw malformed
  if (read === 'context' && data.actor_user_id !== actor) {
    throw createError({ statusCode: 401, statusMessage: AuthErrorCode.SESSION_REVOKED })
  }
  if (read === 'user' && data.user_id !== getRouterParam(event, 'id')?.toLowerCase()) throw malformed
  return data
}

export function adminReadHandler(read: Read) {
  return defineEventHandler(async (event) => {
    setResponseHeader(event, 'Cache-Control', 'private, no-store')
    function fail(statusCode: number, statusMessage: string) {
      setResponseStatus(event, statusCode, statusMessage)
      return { statusCode, statusMessage }
    }
    let retrying = false
    try {
      const path = readPath(event, read)
      const session = await requireSession(event)
      return await withTokenRefresh(event, session, async token => {
        try {
          return await requestRead(event, path, read, token, session.id)
        } catch (error) {
          // withTokenRefresh handles initial and refresh failures, but not retry failures
          if (retrying && getH3ErrorMessage(error) === AuthErrorCode.SESSION_REVOKED) {
            clearBffSession(event)
          }
          throw error
        }
      }, { onRefresh: () => { retrying = true } })
    } catch (error) {
      if (error instanceof ReadFailure) return fail(error.status, error.code)
      const code = getH3ErrorMessage(error)
      if (code === 'Unauthorized') return fail(401, 'AUTH_REQUIRED')
      if (code === AuthErrorCode.SESSION_REVOKED) {
        return fail(401, 'SESSION_REVOKED')
      }
      return fail(503, 'ADMIN_SERVICE_UNAVAILABLE')
    }
  })
}
