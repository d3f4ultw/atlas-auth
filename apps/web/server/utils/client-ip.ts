import {
  ClientIpCidrParseError,
  parseTrustedCidrs,
  type TrustedCidr,
} from '../client-ip-cidr'

export {
  ClientIpCidrParseError,
  parseTrustedCidr,
  parseTrustedCidrs,
  trustedCidrContains,
  type TrustedCidr,
} from '../client-ip-cidr'
export {
  ClientIpParseError,
  parseCanonicalIp,
  type CanonicalIp,
  type IpFamily,
} from '../client-ip-parser'

export const CLIENT_IP_MODE = {
  LOCAL_DEVELOPMENT: 'local-development',
  TRUSTED_HEADER: 'trusted-header',
} as const

export const CLIENT_IP_MODE_LOCAL_DEVELOPMENT = CLIENT_IP_MODE.LOCAL_DEVELOPMENT

export type ClientIpMode = (typeof CLIENT_IP_MODE)[keyof typeof CLIENT_IP_MODE]

export type ClientIpConfig = {
  readonly mode: ClientIpMode
  readonly trustedCidrs: readonly TrustedCidr[]
}

export type ClientIpConfigInput = {
  readonly mode?: string
  readonly trustedCidrs?: string
  readonly appEnv: string
}

export type ClientIpConfigVariable = 'mode' | 'trustedCidrs'

export class ClientIpModeError extends Error {
  override readonly name = 'ClientIpModeError'

  constructor(readonly value: string) {
    super(`invalid client-IP mode: ${JSON.stringify(value)}`)
  }
}

export class ClientIpConfigError extends Error {
  override readonly name = 'ClientIpConfigError'

  constructor(
    readonly variable: ClientIpConfigVariable,
    readonly reason: 'invalid-mode' | 'invalid-cidr' | 'empty-trusted-cidrs' | 'local-development-environment',
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options)
  }
}

export function parseClientIpMode(raw?: string): ClientIpMode {
  if (raw === undefined) return CLIENT_IP_MODE.LOCAL_DEVELOPMENT

  switch (raw.trim()) {
    case CLIENT_IP_MODE.LOCAL_DEVELOPMENT:
    case 'local_development':
      return CLIENT_IP_MODE.LOCAL_DEVELOPMENT
    case CLIENT_IP_MODE.TRUSTED_HEADER:
    case 'trusted_header':
      return CLIENT_IP_MODE.TRUSTED_HEADER
    default:
      throw new ClientIpModeError(raw)
  }
}

export function parseClientIpConfig(input: ClientIpConfigInput): ClientIpConfig {
  let mode: ClientIpMode
  try {
    mode = parseClientIpMode(input.mode)
  }
  catch (error) {
    if (error instanceof ClientIpModeError) {
      throw new ClientIpConfigError(
        'mode',
        'invalid-mode',
        error.message,
        { cause: error },
      )
    }
    throw error
  }

  let trustedCidrs: readonly TrustedCidr[]
  try {
    trustedCidrs = parseTrustedCidrs(input.trustedCidrs)
  }
  catch (error) {
    if (error instanceof ClientIpCidrParseError) {
      throw new ClientIpConfigError(
        'trustedCidrs',
        'invalid-cidr',
        error.message,
        { cause: error },
      )
    }
    throw error
  }

  switch (mode) {
    case CLIENT_IP_MODE.LOCAL_DEVELOPMENT:
      if (input.appEnv !== 'development') {
        throw new ClientIpConfigError(
          'mode',
          'local-development-environment',
          'local-development mode requires APP_ENV=development',
        )
      }
      return { mode, trustedCidrs }
    case CLIENT_IP_MODE.TRUSTED_HEADER:
      if (trustedCidrs.length === 0) {
        throw new ClientIpConfigError(
          'trustedCidrs',
          'empty-trusted-cidrs',
          'trusted-header mode requires at least one trusted CIDR',
        )
      }
      return { mode, trustedCidrs }
    default:
      return assertNever(mode)
  }
}

function assertNever(value: never): never {
  throw new TypeError(`unexpected client-IP variant: ${String(value)}`)
}
