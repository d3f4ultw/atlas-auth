import {
  ClientIpParseError,
  createCanonicalIp,
  maskBits,
  parseRawIp,
  type CanonicalIp,
  type ParsedIp,
} from './client-ip-parser'

export type TrustedCidr = {
  readonly network: CanonicalIp
  readonly prefixLength: number
}

export class ClientIpCidrParseError extends Error {
  override readonly name = 'ClientIpCidrParseError'

  constructor(
    readonly value: string,
    readonly reason: string,
    cause?: ClientIpParseError,
  ) {
    super(`invalid trusted client-IP CIDR (${reason}): ${JSON.stringify(value)}`, { cause })
  }
}

export function parseTrustedCidr(raw: string): TrustedCidr {
  if (raw.length === 0 || raw.trim() !== raw || raw.includes(',')) {
    throw new ClientIpCidrParseError(raw, 'one CIDR literal is required')
  }

  const parts = raw.split('/')
  if (parts.length !== 2) {
    throw new ClientIpCidrParseError(raw, 'one IP/prefix pair is required')
  }

  const ipText = parts[0]
  const prefixText = parts[1]
  if (ipText === undefined || prefixText === undefined || ipText.length === 0 || prefixText.length === 0) {
    throw new ClientIpCidrParseError(raw, 'one IP/prefix pair is required')
  }

  let parsed: ParsedIp
  try {
    parsed = parseRawIp(ipText)
  }
  catch (error) {
    if (error instanceof ClientIpParseError) {
      throw new ClientIpCidrParseError(raw, error.reason, error)
    }
    throw error
  }

  if (!/^\d+$/.test(prefixText) || (prefixText.length > 1 && prefixText.startsWith('0'))) {
    throw new ClientIpCidrParseError(raw, 'prefix length must be an unsigned decimal integer')
  }

  const sourcePrefix = Number(prefixText)
  const prefixLength = parsed.wasMappedIpv6 ? sourcePrefix - 96 : sourcePrefix
  const maxPrefix = parsed.ip.family === 4 ? 32 : 128
  if (!Number.isInteger(sourcePrefix) || prefixLength < 0 || prefixLength > maxPrefix) {
    throw new ClientIpCidrParseError(raw, `prefix length must be between 0 and ${maxPrefix}`)
  }

  if (prefixLength === 0) {
    throw new ClientIpCidrParseError(
      raw,
      'prefix length must be 1 or greater',
    )
  }

  const networkBits = maskBits(parsed.ip.bits, prefixLength, maxPrefix)
  return {
    network: createCanonicalIp(parsed.ip.family, networkBits),
    prefixLength,
  }
}

export function parseTrustedCidrs(raw?: string): readonly TrustedCidr[] {
  if (raw === undefined || raw.trim() === '') return []

  return raw.split(',').map((entry) => {
    const trimmed = entry.trim()
    if (trimmed === '') {
      throw new ClientIpCidrParseError(raw, 'empty CIDR list entry')
    }
    return parseTrustedCidr(trimmed)
  })
}

export function trustedCidrContains(cidr: TrustedCidr, ip: CanonicalIp): boolean {
  if (cidr.network.family !== ip.family) return false
  return maskBits(ip.bits, cidr.prefixLength, ip.family === 4 ? 32 : 128)
    === cidr.network.bits
}
