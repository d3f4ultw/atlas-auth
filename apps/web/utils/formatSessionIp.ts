/**
 * Normalizes a session IP string for display.
 *
 * Steps (in order):
 *   1. null / undefined / empty / whitespace-only  -> "Unknown IP"
 *   2. Trim surrounding whitespace.
 *   3. Strip any trailing INET netmask suffix (e.g. "/32", "/128").
 *   4. If the cleaned host (uppercased for IPv6 normalization) is a
 *      loopback address -> "Local device".
 *      Loopback matches:
 *        - "127.0.0.1"
 *        - anything starting with "127."  (RFC 1122, 127.0.0.0/8)
 *        - "::1"
 *        - "0:0:0:0:0:0:0:1"
 *   5. Otherwise return the cleaned IP unchanged.
 *
 * Pure, side-effect free, no I/O, no logging.
 */
export function formatSessionIp(ip: string | null | undefined): string {
  if (ip == null) return 'Unknown IP'

  const trimmed = ip.trim()
  if (trimmed === '') return 'Unknown IP'

  const slashIndex = trimmed.indexOf('/')
  const cleaned = slashIndex >= 0 ? trimmed.slice(0, slashIndex) : trimmed

  const normalized = cleaned.toUpperCase()
  if (
    normalized === '127.0.0.1'
    || normalized.startsWith('127.')
    || normalized === '::1'
    || normalized === '0:0:0:0:0:0:0:1'
  ) {
    return 'Local device'
  }

  return cleaned
}
