/**
 * Validates a server-configured HTTP cookie name.
 *
 * The resolver is intentionally pure: runtime configuration is read by the
 * request-bound owner in authserver.ts, then passed here for validation.
 */
const HTTP_COOKIE_TOKEN_PATTERN = /^[A-Za-z0-9!#$%&'*+.^_\x60|~-]+$/
const MAX_COOKIE_NAME_LENGTH = 256

export function resolveAuthChallengeCookieName(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_COOKIE_NAME_LENGTH) {
    return undefined
  }

  return HTTP_COOKIE_TOKEN_PATTERN.test(value) ? value : undefined
}

const sensitiveCookieSuffixes = {
  mutation: '',
  access: '.access',
  passwordUpdate: '.password-update',
  googleProof: '.google-proof',
  googleTransaction: '.google-transaction',
} as const

export function resolveSensitiveCookieName(value: unknown, kind: keyof typeof sensitiveCookieSuffixes) {
  const base = resolveAuthChallengeCookieName(value)
  return base && resolveAuthChallengeCookieName(base + sensitiveCookieSuffixes[kind])
}

export function hasValidChallengeCookieConfiguration(challenge: unknown, sensitive: unknown): boolean {
  const base = resolveAuthChallengeCookieName(sensitive)
  return Boolean(base && resolveAuthChallengeCookieName(challenge)
    && Object.values(sensitiveCookieSuffixes).every(suffix =>
      resolveAuthChallengeCookieName(base + suffix),
    ))
}
