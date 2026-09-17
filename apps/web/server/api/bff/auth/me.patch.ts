import { callAuthServer } from '~/server/utils/auth-client'
import { requireSession } from '~/server/utils/authserver'
import { isUserObject } from '~/server/utils/auth-validators'
import { BffErrorCode, requireOrigin, sendBffError } from '~/server/utils/errors'
import { withTokenRefresh } from '~/server/utils/withTokenRefresh'
import { normalizeAuthUser } from '~/utils/auth-identity'
import { normalizeRequiredNamePart } from '~/utils/name-validation'

export default defineEventHandler(async (event) => {
  requireOrigin(event)
  const session = await requireSession(event)
  const body = await readBody(event)
  if (!body || typeof body !== 'object' || Array.isArray(body)
    || Object.keys(body).some(key => !['firstName', 'lastName'].includes(key))) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const firstName = normalizeRequiredNamePart(body.firstName)
  const lastName = normalizeRequiredNamePart(body.lastName)
  if (!firstName || !lastName) {
    return sendBffError(event, BffErrorCode.VALIDATION_ERROR, 400)
  }
  const upstream = await withTokenRefresh(event, session, token =>
    callAuthServer(event, '/auth/me', {
      method: 'PATCH',
      token,
      validate: isUserObject,
      body: { first_name: firstName, last_name: lastName },
    }),
  )
  if (upstream.id !== session.id) {
    return sendBffError(event, BffErrorCode.SESSION_REVOKED, 401)
  }
  return {
    user: {
      ...normalizeAuthUser(upstream),
      has_password: upstream.has_password,
      email_verified_at: upstream.email_verified_at,
    },
  }
})
