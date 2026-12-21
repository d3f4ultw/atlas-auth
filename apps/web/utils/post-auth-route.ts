import { isAdminUuid } from './admin-id'

export const DEFAULT_POST_AUTH_ROUTE = '/dashboard'
const RETURN_ROUTES = new Set([
  '/dashboard', '/profile/settings', '/profile/sessions', '/profile/authentication',
  '/profile/password', '/admin/users', '/admin/audit',
])
const returnAliases: ReadonlyMap<string, string> = new Map([
  ['/settings', '/profile/settings'],
  ['/sessions', '/profile/sessions'],
  ['/security', '/profile/authentication'],
  ['/admin', '/admin/users'],
])

export function resolveReturnPath(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 2048) return null

  const pathname = returnAliases.get(value) ?? value
  if (RETURN_ROUTES.has(pathname)) return pathname

  const userDetailPrefix = '/admin/users/'
  return pathname.startsWith(userDetailPrefix) && isAdminUuid(pathname.slice(userDetailPrefix.length))
    ? pathname
    : null
}

export function loginReturnLocation(path: string) {
  const returnTo = resolveReturnPath(path)
  return { path: '/login', query: returnTo ? { returnTo } : {} }
}

export function resolveRequestedPostAuthRoute(value: unknown, configured: unknown): string {
  return resolveReturnPath(value) ?? resolvePostAuthRoute(configured)
}

const INTERNAL_ORIGIN = 'https://post-auth-route.invalid'
const ENCODED_LINE_BREAK_PATTERN = /%0a|%0d/i

function containsControlCharacter(value: string): boolean {
  return [...value].some((character) => {
    const codePoint = character.codePointAt(0) ?? 0
    return codePoint <= 0x1f || codePoint === 0x7f
  })
}

/**
 * Resolve the configured authenticated landing route without permitting an
 * external or malformed redirect target.
 *
 * The value is intentionally a public runtime setting because both browser
 * navigation and server-side OAuth redirects must use the same policy.
 */
export function resolvePostAuthRoute(value: unknown): string {
  if (typeof value !== 'string') return DEFAULT_POST_AUTH_ROUTE

  const candidate = value.trim()
  if (
    candidate.length === 0
    || !candidate.startsWith('/')
    || candidate.startsWith('//')
    || candidate.includes('\\')
    || candidate.includes('#')
    || containsControlCharacter(candidate)
    || ENCODED_LINE_BREAK_PATTERN.test(candidate)
  ) {
    return DEFAULT_POST_AUTH_ROUTE
  }

  try {
    const parsed = new URL(candidate, INTERNAL_ORIGIN)
    if (parsed.origin !== INTERNAL_ORIGIN || !parsed.pathname.startsWith('/')) {
      return DEFAULT_POST_AUTH_ROUTE
    }

    return `${parsed.pathname}${parsed.search}`
  } catch {
    return DEFAULT_POST_AUTH_ROUTE
  }
}
