import { defineEventHandler, readBody } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession, type AuthSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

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

// ── Request shape ────────────────────────────────────────────────────────

interface ChangePasswordRequest {
  currentPassword: string
  newPassword: string
  totpCode?: string
}

// ── Route ────────────────────────────────────────────────────────────────

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const session: AuthSession = await requireSession(event)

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

  try {
    await withTokenRefresh(event, session, async (token) => {
      await callAuthServer(event, '/auth/change-password', {
        method: 'POST',
        body: {
          current_password: body.currentPassword,
          new_password: body.newPassword,
          ...(body.totpCode ? { totp_code: body.totpCode } : {}),
        },
        token,
        expectNoData: true,
      })
    })

    return { status: 'ok' }
  } catch (err) {
    // Distinguish wrong current password from other 401s.
    // Match only when the AuthServer explicitly says "current password is incorrect".
    const authErr = getAuthError(err)
    if (authErr !== null && authErr.statusCode === 401 && authErr.authMessage.includes('current password is incorrect')) {
      return sendBffError(event, BffErrorCode.UNAUTHORIZED, 401)
    }

    // All other errors propagate through the standard mapping chain.
    const statusMessage = getH3ErrorMessage(err)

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
