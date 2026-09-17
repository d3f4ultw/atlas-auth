import { createHmac } from 'node:crypto'

function decodeBase32(value: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const normalized = value.toUpperCase().replace(/[^A-Z2-7]/g, '')
  let buffer = 0
  let bits = 0
  const output: number[] = []
  for (const character of normalized) {
    const index = alphabet.indexOf(character)
    if (index < 0) throw new Error('invalid TOTP secret')
    buffer = (buffer << 5) | index
    bits += 5
    if (bits >= 8) {
      bits -= 8
      output.push((buffer >> bits) & 0xff)
    }
  }
  return Buffer.from(output)
}

export function secretFromOtpUri(uri: string): string {
  const parsed = new URL(uri)
  const secret = parsed.searchParams.get('secret')
  if (!secret) throw new Error('TOTP enrollment URI did not contain a secret')
  return secret
}

export function totp(secret: string, timestamp = Date.now()): string {
  const counter = Math.floor(timestamp / 1000 / 30)
  const counterBuffer = Buffer.alloc(8)
  counterBuffer.writeBigUInt64BE(BigInt(counter))
  const digest = createHmac('sha1', decodeBase32(secret)).update(counterBuffer).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = ((digest[offset] & 0x7f) << 24)
    | ((digest[offset + 1] & 0xff) << 16)
    | ((digest[offset + 2] & 0xff) << 8)
    | (digest[offset + 3] & 0xff)
  return String(binary % 1_000_000).padStart(6, '0')
}
