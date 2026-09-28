import { getQuery, sendRedirect } from 'h3'
import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import {
  BffErrorCode,
  getH3ErrorMessage,
  mapAuthErrorToBff,
} from '~/server/utils/errors'
import {
  clearSensitiveGoogleReauthCookies,
  getSensitiveGoogleBrowserProof,
  getSensitiveGoogleTransactionId,
} from '~/server/utils/sensitive-google-reauth-cookie'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isSensitiveGoogleReauthCallbackResponse } from '~/server/utils/auth-validators'
import { setSensitiveReauthAccessVisitCookie } from '~/server/utils/sensitive-reauth-cookie'
import {
  logSensitiveGoogleAccountConfirmation,
  newSensitiveGoogleAccountConfirmationCorrelationId,
  safeSensitiveGoogleReauthCode,
} from '~/server/utils/sensitive-google-reauth-diagnostics'

function queryString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined
}

export default defineEventHandler(async (event) => {
  const correlationId = newSensitiveGoogleAccountConfirmationCorrelationId()
  logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.callback', correlationId)
  const redirect = (
    location: string,
    destination: string,
    reason: string,
    callbackSuccess = false,
  ) => {
    logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.redirect', correlationId, {
      destination,
      reason,
      callback_success: callbackSuccess,
      emitted_status_code: 302,
      location_path_category: destination,
    })
    return sendRedirect(event, location, 302)
  }

  try {
    const session = await requireSession(event)
    const browserProof = getSensitiveGoogleBrowserProof(event)
    const transactionId = getSensitiveGoogleTransactionId(event)
    const query = getQuery(event)
    const state = queryString(query.state)
    const code = queryString(query.code)
    const providerError = queryString(query.error)

    logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.callback', correlationId, {
      browser_proof_present: Boolean(browserProof),
      transaction_cookie_present: Boolean(transactionId),
      state_present: Boolean(state),
      code_present: Boolean(code),
      provider_error_present: Boolean(providerError),
    })

    if (!browserProof || !transactionId || !state || (!code && !providerError)) {
      logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.authserver_failure', correlationId, {
        error_code: 'CALLBACK_INPUT_INVALID',
      })
      return redirect('/profile/authentication?reauth_error=failed', 'authentication', 'callback_input_invalid')
    }

    try {
      logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.authserver_request_start', correlationId)
      const data = await withTokenRefresh(event, session, (token) =>
        callAuthServer(event, '/auth/2fa/sensitive/google/callback', {
          method: 'POST',
          token,
          headers: {
            'X-Auth-Sensitive-OIDC-Browser-Proof': browserProof,
            'X-Correlation-Id': correlationId,
          },
          body: {
            transaction_id: transactionId,
            state,
            ...(code ? { code } : {}),
            ...(providerError ? { error: providerError } : {}),
          },
          validate: isSensitiveGoogleReauthCallbackResponse,
        }),
      )
      setSensitiveReauthAccessVisitCookie(event, data.access_grant_id)
      logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.authserver_success', correlationId, {
        callback_success: true,
      })
      return redirect('/profile/authentication/two-factor', 'two_factor', 'authserver_success', true)
    } catch (err) {
      const statusMessage = getH3ErrorMessage(err)
      logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.authserver_failure', correlationId, {
        error_code: safeSensitiveGoogleReauthCode(statusMessage),
      })
      if (statusMessage === BffErrorCode.SESSION_EXPIRED || statusMessage === BffErrorCode.SESSION_REVOKED) {
        return redirect('/login?error=session', 'login', 'session_invalid')
      }
      if (typeof statusMessage === 'string' && Object.values(AuthErrorCode).includes(statusMessage as AuthErrorCode)) {
        const mapped = mapAuthErrorToBff(statusMessage as AuthErrorCode)
        const failure = mapped.bffCode === BffErrorCode.PROVIDER_IDENTITY_MISMATCH
          ? 'identity-mismatch'
          : mapped.bffCode === BffErrorCode.SENSITIVE_TRANSACTION_EXPIRED
            ? 'expired'
            : 'failed'
        return redirect(`/profile/authentication?reauth_error=${failure}`, 'authentication', `authserver_${failure}`)
      }
      return redirect('/profile/authentication?reauth_error=failed', 'authentication', 'authserver_failed')
    }
  } catch (err) {
    logSensitiveGoogleAccountConfirmation('bff.google_sensitive_account_confirmation.authserver_failure', correlationId, {
      error_code: safeSensitiveGoogleReauthCode(getH3ErrorMessage(err)),
    })
    return redirect('/profile/authentication?reauth_error=failed', 'authentication', 'callback_handler_failed')
  } finally {
    try { clearSensitiveGoogleReauthCookies(event) } catch { /* best-effort cleanup */ }
  }
})
