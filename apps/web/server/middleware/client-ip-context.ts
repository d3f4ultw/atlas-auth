import {
  getCanonicalClientIp,
  stageCanonicalClientIpForInternalFetch,
} from '~/server/utils/client-ip-request'

/**
 * Resolve the public client IP once for the outer request.
 *
 * Nuxt SSR uses Nitro's in-process fetch for local BFF calls. Those nested
 * events receive forwarded request headers but have a synthetic socket peer;
 * H3's context option is not retained by the current node-mock request path.
 * Seal the already-validated value into a server-only request header so the
 * nested event can recover it without trusting browser-supplied identity.
 */
export default defineEventHandler((event) => {
  if (typeof event.context.canonicalClientIp === 'string') return

  try {
    const canonicalClientIp = getCanonicalClientIp(event).value
    event.context.canonicalClientIp = canonicalClientIp
    stageCanonicalClientIpForInternalFetch(event, canonicalClientIp)
  }
  catch {
    // Keep the context unset when the outer request cannot establish the
    // canonical IP. Route handlers will re-run the same fail-closed boundary;
    // an empty peer and a caller-supplied forwarding header are never enough
    // to establish renderer provenance.
  }
})
