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
    // Keep the context unset when the outer request cannot establish the
    // canonical IP. Route handlers will re-run the same fail-closed boundary;
    // an empty peer and a caller-supplied forwarding header are never enough
    // to establish renderer provenance.
  }
})
