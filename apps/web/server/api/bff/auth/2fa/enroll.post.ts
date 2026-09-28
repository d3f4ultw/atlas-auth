import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { emitTiming, genCorrelationId } from '~/server/utils/timing'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isEnrollResponse } from '~/server/utils/auth-validators'

export default defineEventHandler(async (event) => {
  const correlationId = genCorrelationId()
  const totalStart = performance.now()
  requireOrigin(event)

  const sessionStart = performance.now()
  const session = await requireSession(event)
  emitTiming(correlationId, 'bff.two_factor.enroll.require_session', sessionStart)

  try {
    const authServerStart = performance.now()
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/enroll', {
        method: 'POST',
        token,
        headers: { 'X-Correlation-Id': correlationId },
        validate: isEnrollResponse,
      }),
    )
    emitTiming(correlationId, 'bff.two_factor.enroll.authserver_call', authServerStart)
    emitTiming(correlationId, 'bff.two_factor.enroll.total', totalStart)
    return data
  } catch (err) {
    emitTiming(correlationId, 'bff.two_factor.enroll.total', totalStart)
    const statusMessage = getH3ErrorMessage(err)
    if (statusMessage && Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }
    if (statusMessage && Object.values(AuthErrorCode).includes(statusMessage as AuthErrorCode)) {
      const mapped = mapAuthErrorToBff(statusMessage as AuthErrorCode)
      return sendBffError(event, mapped.bffCode, mapped.status)
    }
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
