import { callAuthServer } from '~/server/utils/auth-client'
import { clearBffSession, requireSession, type AuthSession } from '~/server/utils/authserver'
import { BffErrorCode, getH3ErrorMessage, requireOrigin } from '~/server/utils/errors'

export default defineEventHandler(async (event) => {
  requireOrigin(event)

  let session: AuthSession | undefined
  try {
    session = await requireSession(event)
  } catch {
    // Idempotent: if the session is already gone, still clear cookies and OK.
    clearBffSession(event)
    return { status: 'ok' }
  }

  try {
    await callAuthServer(event, '/auth/logout', {
      expectNoData: true,
      method: 'POST',
      body: { refresh_token: session.refreshToken },
      token: session.accessToken,
      signal: AbortSignal.timeout(5000),
    })
  } catch (err) {
    const statusMessage = getH3ErrorMessage(err)

    // Re-throw BFF errors (already mapped).
    if (Object.values(BffErrorCode).includes(statusMessage as BffErrorCode)) {
      throw err
    }

    // AuthServer errors (including timeout): log and proceed with local cleanup.
    // Never expose raw backend errors — local state is still cleared.
    console.error('logout: AuthServer revoke failed', err)
  }

  clearBffSession(event)
  return { status: 'ok' }
})
