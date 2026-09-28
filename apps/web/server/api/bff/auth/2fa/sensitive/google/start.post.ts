import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import {
  BffErrorCode,
  getH3ErrorMessage,
  mapAuthErrorToBff,
  requireOrigin,
  sendBffError,
} from '~/server/utils/errors'
import { generateOAuthBrowserProof } from '~/server/utils/oauth-browser-proof'
import {
  setSensitiveGoogleReauthCookies,
} from '~/server/utils/sensitive-google-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isSensitiveGoogleReauthStartResponse } from '~/server/utils/auth-validators'
import {
  logSensitiveGoogleAccountConfirmation,
  newSensitiveGoogleAccountConfirmationCorrelationId,
  safeSensitiveGoogleReauthCode,
} from '~/server/utils/sensitive-google-reauth-diagnostics'

export default defineEventHandler(async (event) => {
  const correlationId = newSensitiveGoogleAccountConfirmationCorrelationId()
  logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.start', correlationId)
  requireOrigin(event)
  const session = await requireSession(event)
  const browserProof = generateOAuthBrowserProof()

  try {
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/sensitive/google/start', {
        method: 'POST',
        token,
        headers: {
          'X-Auth-Sensitive-OIDC-Browser-Proof': browserProof,
          'X-Correlation-Id': correlationId,
        },
        validate: isSensitiveGoogleReauthStartResponse,
      }),
    )

    setSensitiveGoogleReauthCookies(event, browserProof, data.transaction_id)
    logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.authserver_success', correlationId)
    logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.redirect', correlationId, {
      destination: 'google',
    })
    return { authorization_url: data.authorization_url }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)
    logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.authserver_failure', correlationId, {
      error_code: safeSensitiveGoogleReauthCode(statusMessage),
    })
    logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.redirect', correlationId, {
      destination: 'authentication',
      reason: 'start_failed',
    })
    if (typeof statusMessage === 'string' && Object.values(AuthErrorCode).includes(statusMessage as AuthErrorCode)) {
      const mapped = mapAuthErrorToBff(statusMessage as AuthErrorCode)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) throw err
    return sendBffError(event, BffErrorCode.PROVIDER_REAUTH_FAILED, 400)
  }
})
