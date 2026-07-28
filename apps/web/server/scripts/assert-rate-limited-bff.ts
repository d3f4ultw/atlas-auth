import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SERVER_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..')

function readServerSource(relativePath: string): string {
  return readFileSync(resolve(SERVER_DIR, relativePath), 'utf8')
}

function assertSharedMappings(): void {
  // Given: the shared AuthServer extraction and BFF mapping sources.
  const authClient = readServerSource('utils/auth-client.ts')
  const errors = readServerSource('utils/errors.ts')

  // When: their typed generic rate-limit branches are inspected.
  const extraction = /coarseCode === 'rate_limited'[\s\S]*?return AuthErrorCode\.RATE_LIMITED/
  const mapping = /case AuthErrorCode\.RATE_LIMITED:[\s\S]*?BffErrorCode\.RATE_LIMITED, status: 429/

  // Then: both enums and both transformations preserve RATE_LIMITED and 429.
  assert.match(authClient, /RATE_LIMITED = 'RATE_LIMITED'/)
  assert.match(authClient, extraction)
  assert.match(errors, /RATE_LIMITED = 'RATE_LIMITED'/)
  assert.match(errors, mapping)
}

function assertCustomCatchMappings(): void {
  // Given: handlers whose custom catches can collapse upstream throttling.
  const passwordResetRoutes = ['request', 'verify', 'confirm']
    .map(name => readServerSource(`api/bff/auth/password-reset/${name}.post.ts`))
  const refresh = readServerSource('api/bff/auth/refresh.post.ts')
  const emailVerify = readServerSource('api/bff/auth/email-verification/challenge-verify.post.ts')
  const emailResend = readServerSource('api/bff/auth/email-verification/challenge-resend.post.ts')

  // When: each route's generic rate-limit branch is inspected.
  const validation429 = /statusCode === 429[\s\S]*?BffErrorCode\.VALIDATION_ERROR, 429/
  const bffRethrow = /Object\.values\(BffErrorCode\)\.includes[\s\S]*?throw err/
  const typedRateLimit = /statusMessage === AuthErrorCode\.RATE_LIMITED[\s\S]*?BffErrorCode\.RATE_LIMITED, 429/

  // Then: all affected catches expose RATE_LIMITED without changing HTTP 429.
  for (const route of passwordResetRoutes) {
    assert.doesNotMatch(route, validation429)
    assert.match(route, bffRethrow)
  }
  assert.match(refresh, typedRateLimit)
  assert.match(emailVerify, typedRateLimit)
  assert.match(emailResend, typedRateLimit)
}

function assertResendMappingsRemainDistinct(): void {
  // Given: the email-verification challenge resend custom catch.
  const source = readServerSource('api/bff/auth/email-verification/challenge-resend.post.ts')

  // When: resend-specific and generic rate-limit branches are inspected.
  const cooldownIndex = source.indexOf('AuthErrorCode.RESEND_COOLDOWN')
  const challengeLimitIndex = source.indexOf('AuthErrorCode.RESEND_LIMIT_REACHED')
  const accountLimitIndex = source.indexOf('AuthErrorCode.ACCOUNT_RESEND_LIMIT_REACHED')
  const genericLimitIndex = source.indexOf('AuthErrorCode.RATE_LIMITED')

  // Then: existing resend mappings remain present and take priority.
  assert.ok(cooldownIndex >= 0)
  assert.ok(challengeLimitIndex > cooldownIndex)
  assert.ok(accountLimitIndex > challengeLimitIndex)
  assert.ok(genericLimitIndex > accountLimitIndex)
}

function assertOAuthMappings(): void {
  // Given: all BFF handlers backed by the rate-limited AuthServer OAuth router.
  const capabilities = readServerSource('api/bff/auth/oauth/capabilities.get.ts')
  const initiation = readServerSource('api/bff/auth/oauth/google.get.ts')
  const callback = readServerSource('api/bff/auth/oauth/google/callback.get.ts')

  // When: their upstream 429 handling and broad catches are inspected.
  const typed429 = /status === 429[\s\S]*?sendBffError\(event, BffErrorCode\.RATE_LIMITED, 429\)/
  const typedRethrow = /getH3ErrorMessage\(err\) === BffErrorCode\.RATE_LIMITED[\s\S]*?throw err/

  // Then: rate limits escape while every existing non-429 fallback remains.
  assert.match(capabilities, /getH3ErrorMessage\(err\) === AuthErrorCode\.RATE_LIMITED[\s\S]*?throw err/)
  assert.match(capabilities, /return \{ google_oauth_enabled: false \}/)
  assert.match(initiation, typed429)
  assert.match(initiation, typedRethrow)
  assert.match(initiation, /sendRedirect\(event, '\/login\?error=oauth', 302\)/)
  assert.match(callback, typed429)
  assert.match(callback, typedRethrow)
  assert.match(callback, /oauth_account_conflict/)
  assert.match(callback, /sendRedirect\(event, '\/login\?error=oauth', 302\)/)
}

assertSharedMappings()
assertCustomCatchMappings()
assertResendMappingsRemainDistinct()
assertOAuthMappings()
