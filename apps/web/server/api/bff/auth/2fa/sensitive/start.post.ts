import { readBody } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import {
  BffErrorCode,
  getH3ErrorMessage,
  mapAuthErrorToBff,
  requireOrigin,
  sendBffError,
} from '~/server/utils/errors'
import {
  clearSensitiveReauthCookie,
  clearSensitiveReauthAccessCookie,
  getSensitiveReauthAccessCookie,
  setSensitiveReauthAccessCookie,
  setSensitiveReauthCookie,
} from '~/server/utils/sensitive-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isSensitiveReauthStartResponse } from '~/server/utils/auth-validators'

type SensitiveAction =
  | 'disableTwoFactor'
  | 'regenerateRecoveryCodes'
  | 'accessTwoFactorManagement'

const AUTH_SERVER_ACTION: Record<
  SensitiveAction,
  'disable_two_factor' | 'regenerate_recovery_codes' | 'access_two_factor_management'
> = {
  disableTwoFactor: 'disable_two_factor',
  regenerateRecoveryCodes: 'regenerate_recovery_codes',
  accessTwoFactorManagement: 'access_two_factor_management',
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isAuthErrorCode(value: unknown): value is AuthErrorCode {
  return typeof value === 'string' && Object.values(AuthErrorCode).includes(value as AuthErrorCode)
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  const session = await requireSession(event)
  const body = await readBody(event)

  if (!isRecord(body) || typeof body.action !== 'string' || !Object.hasOwn(AUTH_SERVER_ACTION, body.action)) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  const action = body.action as SensitiveAction
  // The source handle is read only by the BFF and passed to AuthServer. The
  // browser still sends only the public action name and receives only `step`.
  const accessGrantId = action === 'accessTwoFactorManagement'
    ? undefined
    : getSensitiveReauthAccessCookie(event)

  // A mutation start replaces only the mutation challenge. A new page-access
  // start resets both purpose-specific pointers before issuing its replacement.
  clearSensitiveReauthCookie(event)
  if (action === 'accessTwoFactorManagement') {
    clearSensitiveReauthAccessCookie(event)
  }

  try {
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/start', {
        method: 'POST',
        token,
        body: {
          action: AUTH_SERVER_ACTION[action],
          ...(accessGrantId ? { access_grant_id: accessGrantId } : {}),
        },
        validate: isSensitiveReauthStartResponse,
      }),
    )

    // The opaque handle is private to the BFF cookie. Browser JavaScript gets
    // only the next step and cannot forge or replay the server state.
    if (data.step === 'google') {
      if (action === 'accessTwoFactorManagement') return { step: data.step }
      return sendBffError(event, BffErrorCode.PROVIDER_REAUTH_FAILED, 400)
    }
    const challengeId = data.challenge_id
    if (!challengeId) {
      return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
    }
    if (action === 'accessTwoFactorManagement') {
      setSensitiveReauthAccessCookie(event, challengeId)
    } else {
      setSensitiveReauthCookie(event, challengeId)
    }
    return { step: data.step }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // AuthErrorCode and BffErrorCode share several wire values, including
    // SERVER_ERROR. Classify AuthServer failures before the BFF pass-through
    // guard so upstream SERVER_ERROR maps to UPSTREAM_AUTH_ERROR/503.
    if (isAuthErrorCode(statusMessage)) {
      const mapped = mapAuthErrorToBff(statusMessage)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw err
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
