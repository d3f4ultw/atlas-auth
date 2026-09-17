import { callAuthServer } from '~/server/utils/auth-client'
import { requireSession, type AuthSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage } from '~/server/utils/errors'
import { emitTiming, genCorrelationId } from '~/server/utils/timing'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isUserObject } from '~/server/utils/auth-validators'
import { normalizeAuthUser } from '~/utils/auth-identity'

export default defineEventHandler(async (event) => {
  const correlationId = genCorrelationId()
  const _start = performance.now()

  let session: AuthSession | undefined
  const _rs = performance.now()
  try {
    session = await requireSession(event)
  } catch {
    emitTiming(correlationId, 'bff.auth.me.require_session', _rs)
    emitTiming(correlationId, 'bff.auth.me.total', _start)
    return { authenticated: false }
  }
  emitTiming(correlationId, 'bff.auth.me.require_session', _rs)

  try {
    const _as = performance.now()
    const authServerUser = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/me', { token, validate: isUserObject }),
    )
    const user = {
      ...normalizeAuthUser(authServerUser),
      has_password: authServerUser.has_password,
      email_verified_at: authServerUser.email_verified_at,
    }
    emitTiming(correlationId, 'bff.auth.me.authserver_call', _as)
    emitTiming(correlationId, 'bff.auth.me.total', _start)
    return { user }
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // Session confirmed invalid (revoked, expired refresh, reuse detected).
    // withTokenRefresh has already cleared the cookie.
    if (statusMessage === BffErrorCode.SESSION_REVOKED) {
      emitTiming(correlationId, 'bff.auth.me.total', _start)
      return { authenticated: false }
    }

    // Network error or unexpected upstream failure — let the error
    // propagate so Nitro can return a 503. Do NOT return { authenticated:
    // false } here because a transient network error should not trigger a
    // client-side logout.
    throw err
  }
})
