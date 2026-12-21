import { createError, type H3Event } from 'h3'
import { AuthErrorCode } from './auth-client'
import { buildAuthServerHeaders } from './auth-client-headers'
import { fetchAuthServer } from './authserver-transport'
import { buildAuthServerUrl, clearBffSession, requireSession, type AuthSession } from './authserver'
import { getCanonicalClientIp } from './client-ip-request'
import {
  parseAdminActionProof,
  parseAdminConfirmationCredentials,
  parseAdminMutationError,
  parseAdminMutationIntent,
  parseAdminMutationResult,
  parseAdminOperationReference,
  parseAdminOperationReferenceV2,
  type AdminActionProof,
  type AdminConfirmationCredentials,
  type AdminMutationIntent,
  type AdminMutationResult,
  type AdminOperationReference,
  type AdminOperationReferenceV2,
} from './admin-mutation-contract'
import { BffErrorCode, getH3ErrorMessage } from './errors'
import { withTokenRefresh } from './withTokenRefresh'

const OPERATION_REFERENCES_PATH = '/admin/operation-references'
const OPERATION_REFERENCES_V2_PATH = '/admin/operation-references/v2'
const CONFIRMATIONS_PATH = '/admin/confirmations'
const CONFIRMATIONS_V2_PATH = '/admin/confirmations/v2'
const UPSTREAM_TIMEOUT_MS = 15_000

export class AdminMutationFailure extends Error {
  readonly status: number
  readonly code: string
  readonly operationId?: string
  readonly retryAfter?: number

  constructor(status: number, code: string, operationId?: string, retryAfter?: number) {
    super(code)
    this.name = 'AdminMutationFailure'
    this.status = status
    this.code = code
    this.operationId = operationId
    this.retryAfter = retryAfter
  }
}

export interface AdminMutationClient {
  prepare(intent: AdminMutationIntent, version?: 2): Promise<AdminOperationReference | AdminOperationReferenceV2>
  executeAccountMutation(
    intent: AdminMutationIntent,
    reference: AdminOperationReference,
    credentials: AdminConfirmationCredentials,
    version?: 2,
  ): Promise<AdminMutationResult>
  executeSessionRevocation(
    intent: AdminMutationIntent,
    reference: AdminOperationReference,
    credentials: AdminConfirmationCredentials,
    version?: 2,
  ): Promise<AdminMutationResult>
  executeEmailMutation(
    intent: AdminMutationIntent,
    reference: AdminOperationReference,
    credentials: AdminConfirmationCredentials,
    version?: 2,
  ): Promise<AdminMutationResult>
  withConfirmation(
    intent: AdminMutationIntent,
    reference: AdminOperationReference,
    credentials: AdminConfirmationCredentials,
    useProof: (
      proof: AdminActionProof,
      session: Readonly<AuthSession>,
    ) => Promise<AdminMutationResult>,
    version?: 2,
  ): Promise<AdminMutationResult>
}

interface RustEnvelope {
  readonly status: 'ok' | 'error'
  readonly data?: unknown
  readonly error?: unknown
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isRustEnvelope(value: unknown): value is RustEnvelope {
  if (!isRecord(value)) return false
  if (value.status === 'ok') {
    return Object.keys(value).length === 2 && Object.hasOwn(value, 'data')
  }
  if (value.status === 'error') {
    return Object.keys(value).length === 2 && Object.hasOwn(value, 'error')
  }
  return false
}

function safeFailure(status = 503): AdminMutationFailure {
  return new AdminMutationFailure(status, 'ADMIN_SERVICE_UNAVAILABLE')
}

const accountEffects = {
  change_role: { method: 'PATCH', suffix: 'role' },
  suspend_account: { method: 'POST', suffix: 'suspend' },
  disable_account: { method: 'POST', suffix: 'disable' },
  reactivate_account: { method: 'POST', suffix: 'reactivate' },
} as const

const emailEffects = {
  send_password_recovery_email: 'password-recovery',
  resend_email_verification: 'email-verification',
} as const

type RustEffectRequest =
  | { path: `/admin/users/${string}/${(typeof accountEffects)[keyof typeof accountEffects]['suffix']}`; method: 'POST' | 'PATCH'; effect: true; successStatus: 200 }
  | { path: `/admin/users/${string}/sessions/${string}/revoke`; method: 'POST'; effect: true; successStatus: 200 }
  | { path: `/admin/users/${string}/${(typeof emailEffects)[keyof typeof emailEffects]}`; method: 'POST'; effect: true; successStatus: 202 }

type RustMutationRequest =
  | { path: typeof OPERATION_REFERENCES_PATH | typeof OPERATION_REFERENCES_V2_PATH | typeof CONFIRMATIONS_PATH | typeof CONFIRMATIONS_V2_PATH; method: 'POST'; effect?: false }
  | RustEffectRequest

function authFailure(error: unknown): AdminMutationFailure | undefined {
  const code = getH3ErrorMessage(error)
  if (code === 'Unauthorized') return new AdminMutationFailure(401, 'AUTH_REQUIRED')
  if (code === AuthErrorCode.ACCESS_TOKEN_EXPIRED || code === BffErrorCode.SESSION_EXPIRED) {
    return new AdminMutationFailure(401, 'SESSION_EXPIRED')
  }
  if (code === AuthErrorCode.SESSION_REVOKED || code === BffErrorCode.SESSION_REVOKED) {
    return new AdminMutationFailure(401, 'SESSION_REVOKED')
  }
  return undefined
}

async function requestRust<T>(
  event: H3Event,
  request: RustMutationRequest,
  body: unknown,
  token: string,
  operationId: string | undefined,
  parse: (value: unknown) => T | null,
): Promise<T> {
  const clientIp = getCanonicalClientIp(event)
  const headers = buildAuthServerHeaders({ token, body }, clientIp.value)
  const unverified = (status: number) => request.effect
    ? new AdminMutationFailure(503, 'ADMIN_OUTCOME_UNKNOWN', operationId)
    : safeFailure(status)
  const url = buildAuthServerUrl(request.path)
  let response: Response
  try {
    response = await fetchAuthServer(url, {
      method: request.method,
      headers,
      body: JSON.stringify(body),
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    })
  } catch {
    throw unverified(503)
  }

  const envelope: unknown = await response.json().catch(() => undefined)
  if (!isRustEnvelope(envelope)) throw unverified(502)

  if (envelope.status === 'error') {
    const failure = parseAdminMutationError(response.status, envelope, operationId)
    if (!failure) throw unverified(response.status >= 500 ? 503 : 502)

    // Rust uses SESSION_EXPIRED for both expired JWTs and locked session checks
    if (failure.code === 'SESSION_EXPIRED' && !request.effect) {
      throw createError({ statusCode: 401, statusMessage: AuthErrorCode.ACCESS_TOKEN_EXPIRED })
    }
    if (failure.code === 'SESSION_REVOKED' || failure.code === 'AUTH_REQUIRED') {
      throw createError({ statusCode: 401, statusMessage: AuthErrorCode.SESSION_REVOKED })
    }
    const retryAfter = response.headers.get('retry-after')
    throw new AdminMutationFailure(
      failure.status,
      failure.code,
      failure.operation_id,
      failure.code === 'ADMIN_RATE_LIMITED' && retryAfter && /^(?:[1-9]|[1-5][0-9]|60)$/.test(retryAfter)
        ? Number(retryAfter)
        : undefined,
    )
  }

  if (response.status !== (request.effect ? request.successStatus : 200)) throw unverified(502)
  const parsed = parse(envelope.data)
  if (parsed === null) throw unverified(502)
  return parsed
}

export async function createAdminMutationClient(event: H3Event): Promise<AdminMutationClient> {
  let session: AuthSession
  try {
    session = await requireSession(event)
  } catch (error) {
    throw authFailure(error) ?? safeFailure()
  }

  const withCurrentToken = <T>(operation: (token: string) => Promise<T>): Promise<T> => {
    let tokensRefreshed = false
    return withTokenRefresh(event, session, operation, {
      onTokensRefreshed: (tokens) => {
        tokensRefreshed = true
        session.accessToken = tokens.accessToken
        session.refreshToken = tokens.refreshToken
      },
    }).catch((error: unknown) => {
      if (tokensRefreshed && getH3ErrorMessage(error) === AuthErrorCode.SESSION_REVOKED) {
        clearBffSession(event)
      }
      throw error
    })
  }

  function executeEffect(
    intent: AdminMutationIntent,
    reference: AdminOperationReference,
    credentials: AdminConfirmationCredentials,
    request: RustEffectRequest,
    version?: 2,
  ) {
    return client.withConfirmation(intent, reference, credentials, async (proof) => {
      const payload = {
        operation_id: proof.proof_id,
        expected_target: intent.expected_target,
        proof: { proof_id: proof.proof_id, proof_secret: proof.proof_secret },
        ...(intent.action === 'change_role' ? intent.parameters : {}),
      }
      try {
        return await withCurrentToken(token => requestRust(
          event,
          request,
          payload,
          token,
          proof.proof_id,
          (value) => {
            const result = parseAdminMutationResult(value)
            if (!result) return null
            return ('acceptance' in result) === (request.successStatus === 202) ? result : null
          },
        ))
      } catch (error) {
        throw authFailure(error) ?? (error instanceof AdminMutationFailure ? error : safeFailure())
      }
    }, version)
  }

  const client: AdminMutationClient = {
    async prepare(intent, version) {
      const checkedIntent = parseAdminMutationIntent(intent)
      if (!checkedIntent) throw new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')
      try {
        return await withCurrentToken(token => requestRust(
          event,
          { path: version === 2 ? OPERATION_REFERENCES_V2_PATH : OPERATION_REFERENCES_PATH, method: 'POST' },
          checkedIntent,
          token,
          undefined,
          version === 2 ? parseAdminOperationReferenceV2 : parseAdminOperationReference,
        ))
      } catch (error) {
        throw authFailure(error) ?? (error instanceof AdminMutationFailure ? error : safeFailure())
      }
    },

    async executeAccountMutation(intent, reference, credentials, version) {
      const checked = parseAdminMutationIntent(intent)
      if (!checked || !(checked.action in accountEffects)) {
        throw new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')
      }
      const effect = accountEffects[checked.action as keyof typeof accountEffects]
      return executeEffect(checked, reference, credentials, {
        path: `/admin/users/${checked.target_user_id}/${effect.suffix}`,
        method: effect.method,
        effect: true,
        successStatus: 200,
      }, version)
    },

    async executeSessionRevocation(intent, reference, credentials, version) {
      const checked = parseAdminMutationIntent(intent)
      if (checked?.action !== 'revoke_session') throw new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')
      return executeEffect(checked, reference, credentials, {
        path: `/admin/users/${checked.target_user_id}/sessions/${checked.parameters.management_id}/revoke`,
        method: 'POST',
        effect: true,
        successStatus: 200,
      }, version)
    },

    async executeEmailMutation(intent, reference, credentials, version) {
      const checked = parseAdminMutationIntent(intent)
      if (checked?.action !== 'send_password_recovery_email' && checked?.action !== 'resend_email_verification') {
        throw new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')
      }
      return executeEffect(checked, reference, credentials, {
        path: `/admin/users/${checked.target_user_id}/${emailEffects[checked.action]}`,
        method: 'POST',
        effect: true,
        successStatus: 202,
      }, version)
    },

    async withConfirmation(intent, reference, credentials, useProof, version) {
      const checkedIntent = parseAdminMutationIntent(intent)
      const checkedReference = parseAdminOperationReference(reference)
      const checkedCredentials = parseAdminConfirmationCredentials(credentials)
      if (!checkedIntent || !checkedReference || !checkedCredentials) {
        throw new AdminMutationFailure(400, 'ADMIN_INVALID_REQUEST')
      }

      const operationId = checkedReference.operation_id
      let proof: AdminActionProof
      try {
        proof = await withCurrentToken(token => requestRust(
          event,
          { path: version === 2 ? CONFIRMATIONS_V2_PATH : CONFIRMATIONS_PATH, method: 'POST' },
          { ...checkedIntent, ...checkedCredentials, operation_reference: checkedReference },
          token,
          operationId,
          parseAdminActionProof,
        ))

        if (proof.proof_id !== operationId) throw safeFailure(502)
      } catch (error) {
        const failure = authFailure(error)
          ?? (error instanceof AdminMutationFailure ? error : safeFailure())
        // An uncertain proof receipt cannot reach the effect callback in this request
        if (failure.code === 'ADMIN_SERVICE_UNAVAILABLE' || failure.code === 'ADMIN_INTERNAL_ERROR'
          || failure.code === 'ADMIN_OUTCOME_UNKNOWN') {
          throw new AdminMutationFailure(failure.status === 502 ? 502 : 503, 'ADMIN_CONFIRMATION_UNAVAILABLE')
        }
        throw failure
      }

      try {
        const result = await useProof(proof, session)
        const checkedResult = parseAdminMutationResult(result)
        if (!checkedResult || checkedResult.operation_id !== operationId) {
          throw new AdminMutationFailure(503, 'ADMIN_OUTCOME_UNKNOWN', operationId)
        }
        return checkedResult
      } catch (error) {
        if (error instanceof AdminMutationFailure) {
          if (error.code === 'ADMIN_OUTCOME_UNKNOWN' && !error.operationId) {
            throw new AdminMutationFailure(503, 'ADMIN_OUTCOME_UNKNOWN', operationId)
          }
          throw error
        }
        throw new AdminMutationFailure(503, 'ADMIN_OUTCOME_UNKNOWN', operationId)
      }
    },
  }
  return client
}
