import { createError, getRequestHeader, type H3Event } from 'h3'
import { endPasswordUpdateAccess } from '~/server/utils/end-password-update-access'

const PASSWORD_UPDATE_PATH = '/profile/password/update'

function isHtmlDocumentRequest(event: H3Event): boolean {
  const accept = getRequestHeader(event, 'accept') ?? ''
  return accept.toLowerCase().includes('text/html')
}

/**
 * Revoke the password-update grant when the browser makes a full-document
 * same-origin navigation away from the protected page. The protected target
 * is skipped so F5/SSR preserve the grant and let route access validate it.
 */
export default defineEventHandler(async (event) => {
  const rawPath = event.node.req.url?.split('?', 1)[0] ?? ''
  if (
    !rawPath
    || rawPath === PASSWORD_UPDATE_PATH
    || rawPath.startsWith('/api/')
    || rawPath.startsWith('/_nuxt/')
    || !isHtmlDocumentRequest(event)
  ) return

  try {
    await endPasswordUpdateAccess(event)
  } catch {
    // Do not render a destination while an active sensitive grant could not
    // be revoked. The browser can retry the navigation after the transient
    // upstream failure clears.
    throw createError({
      statusCode: 503,
      statusMessage: 'Password-update access could not be ended',
    })
  }
})
