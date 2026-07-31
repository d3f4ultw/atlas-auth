import { isIP } from 'node:net'

const ZERO = BigInt(0)
const ONE = BigInt(1)
const GROUP_MASK = BigInt(0xffff)
const IPV4_MASK = BigInt(0xffff_ffff)

export type IpFamily = 4 | 6

export type CanonicalIp = {
  readonly family: IpFamily
  readonly value: string
  readonly bits: bigint
}

export class ClientIpParseError extends Error {
  override readonly name = 'ClientIpParseError'

  constructor(
    readonly value: string,
    readonly reason: 'empty' | 'surrounding-whitespace' | 'multiple-values' | 'malformed' | 'unspecified',
  ) {
    super(`invalid canonical client IP (${reason}): ${JSON.stringify(value)}`)
  }
}

export type ParsedIp = {
  readonly ip: CanonicalIp
  readonly wasMappedIpv6: boolean
}

export function parseCanonicalIp(raw: string): CanonicalIp {
  return parseRawIp(raw).ip
}

export function parseRawIp(raw: string): ParsedIp {
  if (raw.length === 0) throw new ClientIpParseError(raw, 'empty')
  if (raw.trim() !== raw) throw new ClientIpParseError(raw, 'surrounding-whitespace')
  if (raw.includes(',')) throw new ClientIpParseError(raw, 'multiple-values')

  switch (isIP(raw)) {
    case 4: {
      const parsed = parseIpv4(raw)
      if (parsed === null) throw new ClientIpParseError(raw, 'malformed')
      if (parsed.bits === ZERO) throw new ClientIpParseError(raw, 'unspecified')
      return {
        ip: createCanonicalIp(4, parsed.bits),
        wasMappedIpv6: false,
      }
    }
    case 6: {
      const bits = parseIpv6(raw)
      if (bits === null) throw new ClientIpParseError(raw, 'malformed')
      const wasMappedIpv6 = (bits >> BigInt(32)) === GROUP_MASK
      const family: IpFamily = wasMappedIpv6 ? 4 : 6
      const normalizedBits = wasMappedIpv6 ? bits & IPV4_MASK : bits
      if (normalizedBits === ZERO) throw new ClientIpParseError(raw, 'unspecified')
      return {
        ip: createCanonicalIp(family, normalizedBits),
        wasMappedIpv6,
      }
    }
    default:
      throw new ClientIpParseError(raw, 'malformed')
  }
}

function parseIpv4(raw: string): { readonly bits: bigint } | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null

  const octets: number[] = []
  for (const part of parts) {
    if (!/^\d+$/.test(part) || (part.length > 1 && part.startsWith('0'))) return null
    const octet = Number(part)
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null
    octets.push(octet)
  }

  const [first, second, third, fourth] = octets
  if (first === undefined || second === undefined || third === undefined || fourth === undefined) {
    return null
  }
  return {
    bits: (BigInt(first) << BigInt(24))
      | (BigInt(second) << BigInt(16))
      | (BigInt(third) << BigInt(8))
      | BigInt(fourth),
  }
}

function parseIpv6(raw: string): bigint | null {
  const halves = raw.split('::')
  if (halves.length > 2) return null

  const left = parseIpv6Groups(halves[0] ?? '')
  const right = parseIpv6Groups(halves.length === 2 ? halves[1] ?? '' : '')
  if (left === null || right === null) return null

  const groupCount = left.length + right.length
  if (halves.length === 1 && groupCount !== 8) return null
  if (halves.length === 2 && groupCount >= 8) return null

  const groups = [
    ...left,
    ...Array.from({ length: 8 - groupCount }, () => ZERO),
    ...right,
  ]
  if (groups.length !== 8) return null

  return groups.reduce((result, group) => (result << BigInt(16)) | group, ZERO)
}

function parseIpv6Groups(raw: string): bigint[] | null {
  if (raw === '') return []
  const parts = raw.split(':')
  if (parts.some(part => part === '')) return null

  const groups: bigint[] = []
  for (const [index, part] of parts.entries()) {
    if (part.includes('.')) {
      if (index !== parts.length - 1) return null
      const parsed = parseIpv4(part)
      if (parsed === null) return null
      groups.push(parsed.bits >> BigInt(16), parsed.bits & GROUP_MASK)
      continue
    }
    if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null
    groups.push(BigInt(`0x${part}`))
  }
  return groups
}

export function createCanonicalIp(family: IpFamily, bits: bigint): CanonicalIp {
  switch (family) {
    case 4:
      return { family, bits, value: formatIpv4(bits) }
    case 6:
      return { family, bits, value: formatIpv6(bits) }
    default:
      return assertNever(family)
  }
}

function formatIpv4(bits: bigint): string {
  return [24, 16, 8, 0]
    .map(shift => Number((bits >> BigInt(shift)) & BigInt(0xff)))
    .join('.')
}

function formatIpv6(bits: bigint): string {
  const groups = Array.from({ length: 8 }, (_, index) =>
    Number((bits >> BigInt((7 - index) * 16)) & GROUP_MASK),
  )

  let bestStart = -1
  let bestLength = 0
  let currentStart = -1
  for (let index = 0; index <= groups.length; index += 1) {
    const group = groups[index]
    if (group === 0 && currentStart === -1) currentStart = index
    if ((group !== 0 || index === groups.length) && currentStart !== -1) {
      const length = index - currentStart
      if (length > bestLength) {
        bestStart = currentStart
        bestLength = length
      }
      currentStart = -1
    }
  }

  if (bestLength < 2) return groups.map(group => group.toString(16)).join(':')
  const left = groups.slice(0, bestStart).map(group => group.toString(16)).join(':')
  const right = groups.slice(bestStart + bestLength).map(group => group.toString(16)).join(':')
  if (left === '' && right === '') return '::'
  if (left === '') return `::${right}`
  if (right === '') return `${left}::`
  return `${left}::${right}`
}

export function maskBits(bits: bigint, prefixLength: number, width: number): bigint {
  if (prefixLength === 0) return ZERO
  const allBits = (ONE << BigInt(width)) - ONE
  const hostBits = (ONE << BigInt(width - prefixLength)) - ONE
  return bits & (allBits ^ hostBits)
}

function assertNever(value: never): never {
  throw new TypeError(`unexpected client-IP variant: ${String(value)}`)
}
