const UNSAFE_CLIENT_IP_HEADERS = [
  'CF-Connecting-IP',
  'X-Forwarded-For',
  'X-Real-IP',
  'Forwarded',
  'X-Auth-Client-IP',
  'X-Atlas-Internal-Client-IP',
  'X-Atlas-Internal-Client-IP-Proof',
] as const

export type AuthServerHeaderInput = {
  readonly headers?: Record<string, string>
  readonly body?: unknown
  readonly token?: string
}

export function buildAuthServerHeaders(
  input: AuthServerHeaderInput,
  canonicalClientIp: string,
): Headers {
  const headers = new Headers(input.headers)
  for (const header of UNSAFE_CLIENT_IP_HEADERS) {
    headers.delete(header)
  }
  headers.set('X-Auth-Client-IP', canonicalClientIp)
  headers.set('Accept', 'application/json')
  if (input.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (input.token) {
    headers.set('Authorization', `Bearer ${input.token}`)
  }
  return headers
}
