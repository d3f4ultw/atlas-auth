import { defineEventHandler, readBody } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession, type AuthSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import {
  clearPasswordUpdateAccessCookie,
  getPasswordUpdateAccessCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

const PASSWORD_REUSE_MESSAGE = 'new password must differ from current password'

// ── Local type guards ────────────────────────────────────────────────────

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}

function isBffErrorCode(value: unknown): value is BffErrorCode {
  return typeof value === 'string' && Object.values(BffErrorCode).some(code => code === value)
}

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).some(code => code === value)
}

function getAuthError(err: unknown): { statusCode: number; authMessage: string } | null {
  if (!isRecord(err)) return null
  const statusCode = err.statusCode
  if (typeof statusCode !== 'number') return null
  const authMessage = (err as Record<string, unknown>).authMessage
  if (typeof authMessage !== 'string') return null
  return { statusCode, authMessage }
}

function isMissingSessionError(err: unknown): boolean {
  if (!isRecord(err)) return false
  return err.statusCode === 401 && err.statusMessage === 'Unauthorized'
}

// ── Request shape ────────────────────────────────────────────────────────

interface ChangePasswordRequest {
  currentPassword: string
  newPassword: string
}

// ── Route ────────────────────────────────────────────────────────────────

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  let session: AuthSession
  try {
    session = await requireSession(event)
  } catch (err) {
    // Normalize only the exact h3 error emitted by requireSession(). Do not
    // classify unrelated HTTP 401 responses from downstream calls here.
    if (isMissingSessionError(err)) {
      return sendBffError(event, BffErrorCode.SESSION_EXPIRED, 401)
    }
    return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
  }

  const raw = await readBody(event)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const body = raw as ChangePasswordRequest

  if (!body.currentPassword || typeof body.currentPassword !== 'string') {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (!body.newPassword || typeof body.newPassword !== 'string') {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  // The browser never supplies this pointer. The cookie is HttpOnly and the
  // AuthServer request is the only place where the opaque grant handle is
  // forwarded.
  const passwordUpdateAccessGrantId = getPasswordUpdateAccessCookie(event)

  try {
    await withTokenRefresh(event, session, async (token) => {
      await callAuthServer(event, '/auth/change-password', {
        method: 'POST',
        body: {
          current_password: body.currentPassword,
          new_password: body.newPassword,
          ...(passwordUpdateAccessGrantId
            ? { password_update_access_grant_id: passwordUpdateAccessGrantId }
            : {}),
        },
        token,
        expectNoData: true,
      })
    })

    // AuthServer consumes the active grant atomically with the password
    // mutation. Remove the private pointer immediately as well so a later
    // route-exit or bfcache callback cannot reuse a terminal handle.
    clearPasswordUpdateAccessCookie(event)
    return { status: 'ok' }
  } catch (err) {
    // Distinguish wrong current password from other 401s.
    // Match only when the AuthServer explicitly says "current password is incorrect".
    const authErr = getAuthError(err)
    if (authErr !== null && authErr.statusCode === 401 && authErr.authMessage.includes('current password is incorrect')) {
      return sendBffError(event, BffErrorCode.UNAUTHORIZED, 401)
    }
    if (authErr !== null && authErr.statusCode === 400 && authErr.authMessage === PASSWORD_REUSE_MESSAGE) {
      return sendBffError(event, BffErrorCode.PASSWORD_REUSE, 400)
    }

    // All other errors propagate through the standard mapping chain.
    const statusMessage = getH3ErrorMessage(err)

    if (
      statusMessage === AuthErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED
      || statusMessage === BffErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED
    ) {
      clearPasswordUpdateAccessCookie(event)
      return sendBffError(event, BffErrorCode.PASSWORD_UPDATE_ACCESS_REQUIRED, 403)
    }

    if (
      statusMessage === AuthErrorCode.SESSION_REVOKED
      || statusMessage === BffErrorCode.SESSION_EXPIRED
      || statusMessage === BffErrorCode.SESSION_REVOKED
    ) {
      clearPasswordUpdateAccessCookie(event)
    }

    if (isBffErrorCode(statusMessage)) {
      throw err
    }

    if (isAuthErrorCode(statusMessage)) {
      const { bffCode, status } = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, bffCode, status)
    }

    // Unknown error — treat as server error.
    return sendBffError(event, BffErrorCode.SERVER_ERROR, 500)
  }
})
