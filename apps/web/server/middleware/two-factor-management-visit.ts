import { createError, getRequestHeader, type H3Event } from 'h3'
import { endTwoFactorManagementVisit } from '~/server/utils/end-two-factor-management-visit'

const TWO_FACTOR_MANAGEMENT_PATH = '/profile/authentication/two-factor'

function isTwoFactorManagementPath(path: string): boolean {
  return path === TWO_FACTOR_MANAGEMENT_PATH || path.startsWith(`${TWO_FACTOR_MANAGEMENT_PATH}/`)
}

function isHtmlDocumentRequest(event: H3Event): boolean {
  const accept = getRequestHeader(event, 'accept') ?? ''
  return accept.toLowerCase().includes('text/html')
}

/**
 * Covers full-document links that do not pass through Vue Router. The target
 * page itself is skipped so F5/SSR/hydration preserve the active visit. BFF,
 * Nitro assets, and non-HTML requests are also skipped so mutation requests
 * cannot accidentally end page authorization.
 */
export default defineEventHandler(async (event) => {
  const rawPath = event.node.req.url?.split('?', 1)[0] ?? ''
  const isTargetDocument = isTwoFactorManagementPath(rawPath) && isHtmlDocumentRequest(event)

  if (isTargetDocument) return

  if (
    !rawPath
    || rawPath.startsWith('/api/')
    || rawPath.startsWith('/_nuxt/')
    || !isHtmlDocumentRequest(event)
  ) return

  try {
    await endTwoFactorManagementVisit(event)
  } catch {
    // Destination rendering is blocked when the server cannot revoke the
    // source visit. This preserves the fail-closed property for a full-page
    // navigation; a later retry can perform the same idempotent end call.
    throw createError({
      statusCode: 503,
      statusMessage: 'Two-Factor management visit could not be ended',
    })
  }
})
