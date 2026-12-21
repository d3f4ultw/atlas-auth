import { createError, type H3Event } from 'h3'
import { AuthErrorCode, callAuthServer } from './auth-client'
import { buildAuthServerHeaders } from './auth-client-headers'
import { fetchAuthServer } from './authserver-transport'
import { buildAuthServerUrl, clearBffSession, requireSession, type AuthSession } from './authserver'
import { getCanonicalClientIp } from './client-ip-request'
import { isUserObject } from './auth-validators'
import { getH3ErrorMessage } from './errors'
import { AdminMutationFailure } from './admin-mutation-client'
import { readAdminBodylessLifecycleRequest } from './admin-mutation-request'
import { withTokenRefresh } from './withTokenRefresh'
import { isAdminOperationId, parseVersionedAdminOperationStatus } from '../../shared/utils/admin-operation-status'

const UPSTREAM_TIMEOUT_MS = 15_000

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function authFailure(error: unknown): AdminMutationFailure | undefined {
  const code = getH3ErrorMessage(error)
  if (code === 'Unauthorized') return new AdminMutationFailure(401, 'AUTH_REQUIRED')
  if (code === AuthErrorCode.ACCESS_TOKEN_EXPIRED) return new AdminMutationFailure(401, 'SESSION_EXPIRED')
  if (code === AuthErrorCode.SESSION_REVOKED) return new AdminMutationFailure(401, 'SESSION_REVOKED')
  return undefined
}

export async function resolveAdminOperation(event: H3Event, operationId: string) {
  if (!isAdminOperationId(operationId)) throw new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')
  await readAdminBodylessLifecycleRequest(event)

  let session: AuthSession
  try {
    session = await requireSession(event)
  } catch (error) {
    throw authFailure(error) ?? new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE')
  }

  let tokensRefreshed = false
  try {
    return await withTokenRefresh(event, session, async token => {
      const identity = await callAuthServer(event, '/auth/me', { token, validate: isUserObject })
      if (identity.id !== session.id) throw new AdminMutationFailure(401, 'SESSION_REVOKED')

      const clientIp = getCanonicalClientIp(event)
      let response: Response
      try {
        response = await fetchAuthServer(buildAuthServerUrl(`/admin/operations/${operationId}/resolve?version=2`), {
          method: 'POST',
          headers: buildAuthServerHeaders({ token }, clientIp.value),
          cache: 'no-store',
          redirect: 'error',
          signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
        })
      } catch {
        throw new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE')
      }

      const envelope: unknown = await response.json().catch(() => null)
      if (!isRecord(envelope) || Object.keys(envelope).length !== 2) {
        throw new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE')
      }
      if (envelope.status === 'error' && isRecord(envelope.error)
        && Object.keys(envelope.error).length === 2
        && typeof envelope.error.message === 'string') {
        const code = envelope.error.code
        if (response.status === 401) {
          if (code === 'SESSION_EXPIRED') throw createError({ statusCode: 401, statusMessage: AuthErrorCode.ACCESS_TOKEN_EXPIRED })
          if (code === 'SESSION_REVOKED' || code === 'AUTH_REQUIRED') {
            throw createError({ statusCode: 401, statusMessage: AuthErrorCode.SESSION_REVOKED })
          }
        }
        const failures = new Map([
          ['ADMIN_INVALID_REQUEST', 400],
          ['ADMIN_FORBIDDEN', 403],
          ['ADMIN_ASSURANCE_REQUIRED', 403],
          ['ADMIN_INTERNAL_ERROR', 500],
          ['ADMIN_SERVICE_UNAVAILABLE', 503],
        ])
        if (typeof code === 'string' && failures.get(code) === response.status) {
          throw new AdminMutationFailure(response.status, code)
        }
        throw new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE')
      }
      if (response.status !== 200 || envelope.status !== 'ok' || !isRecord(envelope.data)) {
        throw new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE')
      }
      const status = parseVersionedAdminOperationStatus(envelope.data, operationId)
      if (!status) throw new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE')
      return status
    }, {
      onTokensRefreshed: tokens => {
        tokensRefreshed = true
        session.accessToken = tokens.accessToken
        session.refreshToken = tokens.refreshToken
      },
    })
  } catch (error) {
    if (tokensRefreshed && getH3ErrorMessage(error) === AuthErrorCode.SESSION_REVOKED) {
      clearBffSession(event)
    }
    throw authFailure(error) ?? (error instanceof AdminMutationFailure
      ? error
      : new AdminMutationFailure(503, 'ADMIN_SERVICE_UNAVAILABLE'))
  }
}
