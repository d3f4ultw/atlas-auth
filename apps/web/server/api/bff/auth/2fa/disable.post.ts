import { AuthErrorCode, callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, mapAuthErrorToBff, requireOrigin, sendBffError } from '~/server/utils/errors'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'

interface DisableRequest {
  code: string
  password?: string
}

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const session = await requireSession(event)

  const body = await readBody<DisableRequest>(event)
  if (!body || typeof body !== 'object' || Array.isArray(body) || typeof body.code !== 'string') {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  if (body.password !== undefined && typeof body.password !== 'string') {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    const data = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, '/auth/2fa/disable', {
        expectNoData: true,
        method: 'POST',
        token,
        body: { code: body.code, password: body.password },
      }),
    )
    return data
  } catch (err) {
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
