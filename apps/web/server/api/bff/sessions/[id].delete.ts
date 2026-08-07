import { callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, requireOrigin, sendBffError } from '~/server/utils/errors'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { isRevokeSessionResponse } from '~/server/utils/auth-validators'

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  const session = await requireSession(event)
  const id = getRouterParam(event, 'id')
  if (!id) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }

  try {
    const result = await withTokenRefresh(event, session, (token) =>
      callAuthServer(event, `/auth/sessions/${id}`, {
        method: 'DELETE',
        token,
        validate: isRevokeSessionResponse,
      }),
    )
    return result
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }
    return sendBffError(event, BffErrorCode.UPSTREAM_AUTH_ERROR, 503)
  }
})
