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
  const peerValue = event.node.req.socket.remoteAddress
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

export function getCanonicalClientIp(event: ClientIpRequestEvent): CanonicalIp {
  const inheritedClientIp = typeof event.context === 'object'
    && event.context !== null
    && 'canonicalClientIp' in event.context
    ? (event.context as { canonicalClientIp?: unknown }).canonicalClientIp
    : undefined
  if (typeof inheritedClientIp === 'string') {
    return parseCanonicalIp(inheritedClientIp)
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
