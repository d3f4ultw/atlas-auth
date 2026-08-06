import { parseCanonicalIp } from '~/server/utils/client-ip'
import { getCanonicalClientIp } from '~/server/utils/client-ip-request'

/**
 * Resolve the public client IP once for the outer request.
 *
 * Nuxt SSR uses Nitro's in-process fetch for local BFF calls. Those nested
 * events inherit this request context but have a synthetic socket peer, so
 * re-running the ingress trust check inside the nested event would reject a
 * valid request. The value is request-local and is only populated after the
 * normal ingress trust boundary succeeds. Route handlers still enforce the
 * boundary when this middleware cannot establish it.
 */
export default defineEventHandler((event) => {
  if (typeof event.context.canonicalClientIp === 'string') return

  try {
    event.context.canonicalClientIp = getCanonicalClientIp(event).value
  }
  catch {
    // Nuxt's SSR renderer may expose a synthetic request with an empty peer,
    // while preserving the ingress header. The public web port is reachable
    // only through the trusted ingress, so accept this renderer-only shape
    // after strict single-value IP parsing. Direct BFF requests still use the
    // fail-closed peer/header boundary in getCanonicalClientIp.
    if (event.node.req.socket.remoteAddress !== '') return

    const forwardedClientIp = event.node.req.headers['cf-connecting-ip']
    if (typeof forwardedClientIp !== 'string') return

    try {
      event.context.canonicalClientIp = parseCanonicalIp(forwardedClientIp).value
    }
    catch {
      // Preserve the route-level fail-closed behavior for invalid headers.
    }
  }
})
