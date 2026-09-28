import { createHmac, timingSafeEqual } from 'node:crypto'
import { useRuntimeConfig } from '#imports'
import {
  CLIENT_IP_MODE,
  ClientIpConfigError,
  ClientIpParseError,
  parseCanonicalIp,
  parseClientIpConfig,
  trustedCidrContains,
  type CanonicalIp,
  type ClientIpConfig,
} from './client-ip'
import devIngressPeerProof from './dev-ingress-peer-proof'
import { getRequiredServerSecret } from './server-secret'

type RequestHeaderValue = string | readonly string[] | undefined

export type ClientIpRequestEvent = {
  readonly context?: unknown
  readonly node: {
    readonly req: {
      readonly headers: Readonly<Record<string, RequestHeaderValue>>
      readonly socket: {
        readonly remoteAddress?: string
      }
    }
  }
}

export const INTERNAL_CANONICAL_CLIENT_IP_HEADER = 'x-atlas-internal-client-ip'
export const INTERNAL_CANONICAL_CLIENT_IP_PROOF_HEADER = 'x-atlas-internal-client-ip-proof'
export const DEV_INGRESS_PEER_HEADER = devIngressPeerProof.DEV_INGRESS_PEER_HEADER
export const DEV_INGRESS_PEER_PROOF_HEADER = devIngressPeerProof.DEV_INGRESS_PEER_PROOF_HEADER
export const createDevIngressPeerProof = devIngressPeerProof.createDevIngressPeerProof

type ClientIpPropagationEvent = {
  readonly node: {
    readonly req: {
      readonly headers: Readonly<Record<string, RequestHeaderValue>>
    }
  }
}

export class ClientIpBoundaryError extends Error {
  override readonly name = 'ClientIpBoundaryError'

  constructor(
    readonly reason: 'missing-peer' | 'untrusted-peer' | 'missing-forwarded-ip' | 'multiple-forwarded-values',
    options?: ErrorOptions,
  ) {
    super('unable to determine a canonical client IP', options)
  }
}

export type BffClientIpRuntimeConfig = {
  readonly clientIpMode?: string
  readonly trustedIngressCidrs?: string
}

export function parseBffClientIpConfig(
  runtimeConfig: BffClientIpRuntimeConfig,
  appEnv: string,
): ClientIpConfig {
  return parseClientIpConfig({
    mode: runtimeConfig.clientIpMode,
    trustedCidrs: runtimeConfig.trustedIngressCidrs,
    appEnv,
  })
}

export function extractCanonicalClientIp(
  event: ClientIpRequestEvent,
  config: ClientIpConfig,
): CanonicalIp {
  const peerValue = getRequestPeer(event)
  if (peerValue === undefined || peerValue === '') {
    throw new ClientIpBoundaryError('missing-peer')
  }

  const peerIp = parseCanonicalIp(peerValue)

  switch (config.mode) {
    case CLIENT_IP_MODE.LOCAL_DEVELOPMENT:
      return peerIp
    case CLIENT_IP_MODE.TRUSTED_HEADER: {
      if (!config.trustedCidrs.some(cidr => trustedCidrContains(cidr, peerIp))) {
        throw new ClientIpBoundaryError('untrusted-peer')
      }

      const forwardedValue = event.node.req.headers['cf-connecting-ip']
      if (forwardedValue === undefined) {
        throw new ClientIpBoundaryError('missing-forwarded-ip')
      }
      if (typeof forwardedValue !== 'string') {
        throw new ClientIpBoundaryError('multiple-forwarded-values')
      }

      return parseCanonicalIp(forwardedValue)
    }
    default:
      return assertNever(config.mode)
  }
}

function getRequestPeer(event: ClientIpRequestEvent): string | undefined {
  if (typeof event.context === 'object' && event.context !== null) {
    const clientAddress = (event.context as { clientAddress?: unknown }).clientAddress
    if (typeof clientAddress === 'string' && clientAddress !== '') return clientAddress
  }

  const devIngressPeer = readSignedDevIngressPeer(event)
  if (devIngressPeer !== undefined) return devIngressPeer

  return event.node.req.socket.remoteAddress
}

export function getCanonicalClientIp(event: ClientIpRequestEvent): CanonicalIp {
  const inheritedClientIp = typeof event.context === 'object'
    && event.context !== null
    && 'canonicalClientIp' in event.context
    ? (event.context as { canonicalClientIp?: unknown }).canonicalClientIp
    : undefined
  if (typeof inheritedClientIp === 'string') {
    return parseCanonicalIp(inheritedClientIp)
  }

  const internalClientIp = readSignedInternalClientIp(event)
  if (internalClientIp !== undefined) {
    return internalClientIp
  }

  const runtimeConfig = useRuntimeConfig()
  const config = parseBffClientIpConfig(
    {
      clientIpMode: runtimeConfig.clientIpMode,
      trustedIngressCidrs: runtimeConfig.trustedIngressCidrs,
    },
    runtimeConfig.appEnv ?? '',
  )

  try {
    return extractCanonicalClientIp(event, config)
  }
  catch (error) {
    // Nuxt dev can expose a synthetic request without a socket peer for
    // in-process BFF calls. Keep this fallback development-only; production
    // and trusted-header mode must still fail closed when the peer is absent.
    const peerValue = event.node.req.socket.remoteAddress
    if (
      config.mode === CLIENT_IP_MODE.LOCAL_DEVELOPMENT
      && (peerValue === undefined || peerValue === '')
      && error instanceof ClientIpBoundaryError
      && error.reason === 'missing-peer'
    ) {
      return parseCanonicalIp('127.0.0.1')
    }
    throw error
  }
}

/**
 * Stage the validated outer-request identity so Nitro's in-process fetch can
 * carry it into a synthetic BFF event. The proof prevents a browser request
 * from supplying this internal header and bypassing the normal ingress
 * boundary. The header is removed before any AuthServer request.
 */
export function stageCanonicalClientIpForInternalFetch(
  event: ClientIpPropagationEvent,
  canonicalClientIp: string,
): void {
  const headers = event.node.req.headers as Record<string, RequestHeaderValue>
  headers[INTERNAL_CANONICAL_CLIENT_IP_HEADER] = canonicalClientIp
  headers[INTERNAL_CANONICAL_CLIENT_IP_PROOF_HEADER] = createInternalClientIpProof(canonicalClientIp)
}

export function isClientIpBoundaryError(error: unknown): boolean {
  let current = error
  while (current instanceof Error) {
    if (current instanceof ClientIpBoundaryError
      || current instanceof ClientIpConfigError
      || current instanceof ClientIpParseError) {
      return true
    }
    // Walk the cause chain (h3 createError wraps the original error as cause).
    current = current.cause
  }
  return false
}

function assertNever(value: never): never {
  throw new TypeError(`unexpected client-IP mode: ${String(value)}`)
}

function createInternalClientIpProof(canonicalClientIp: string): string {
  return createHmac('sha256', getRequiredServerSecret())
    .update(`atlas-internal-client-ip:v1:${canonicalClientIp}`, 'utf8')
    .digest('hex')
}

function readSignedDevIngressPeer(event: ClientIpRequestEvent): string | undefined {
  if (process.env.NODE_ENV !== 'development') return undefined

  const peer = getHeaderValue(event, DEV_INGRESS_PEER_HEADER)
  const proof = getHeaderValue(event, DEV_INGRESS_PEER_PROOF_HEADER)
  if (typeof peer !== 'string' || typeof proof !== 'string') return undefined

  try {
    const expected = createDevIngressPeerProof(peer)
    const expectedBytes = Buffer.from(expected, 'hex')
    const proofBytes = Buffer.from(proof, 'hex')
    if (expectedBytes.length !== proofBytes.length || !timingSafeEqual(expectedBytes, proofBytes)) {
      return undefined
    }
    return peer
  }
  catch {
    return undefined
  }
}

function readSignedInternalClientIp(event: ClientIpRequestEvent): CanonicalIp | undefined {
  const internalClientIp = getHeaderValue(event, INTERNAL_CANONICAL_CLIENT_IP_HEADER)
  const proof = getHeaderValue(event, INTERNAL_CANONICAL_CLIENT_IP_PROOF_HEADER)
  if (typeof internalClientIp !== 'string' || typeof proof !== 'string') {
    return undefined
  }

  try {
    const expected = createInternalClientIpProof(internalClientIp)
    const expectedBytes = Buffer.from(expected, 'hex')
    const proofBytes = Buffer.from(proof, 'hex')
    if (expectedBytes.length !== proofBytes.length || !timingSafeEqual(expectedBytes, proofBytes)) {
      return undefined
    }
    return parseCanonicalIp(internalClientIp)
  }
  catch {
    // An invalid or forged internal header is not an identity signal. Fall
    // through to the normal fail-closed ingress boundary.
    return undefined
  }
}

function getHeaderValue(event: ClientIpRequestEvent, name: string): RequestHeaderValue {
  return event.node.req.headers[name]
}
