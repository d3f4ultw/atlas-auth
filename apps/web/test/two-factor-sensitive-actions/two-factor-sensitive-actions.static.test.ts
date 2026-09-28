import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..', '..')

function readRepoSource(relativePath: string): string {
  return readFileSync(resolve(REPO_ROOT, relativePath), 'utf8')
}

test('both profile actions use one reusable server-backed modal', () => {
  const page = readRepoSource('apps/web/pages/profile/authentication/two-factor.vue')
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')
  const composable = readRepoSource('apps/web/composables/useTwoFactor.ts')

  assert.equal((page.match(/<ProfileSensitiveTwoFactorReauthModal\b/g) ?? []).length, 1)
  assert.match(page, /openSensitiveReauth\('disableTwoFactor'\)/)
  assert.match(page, /openSensitiveReauth\('regenerateRecoveryCodes'\)/)
  assert.doesNotMatch(page, /showDisableModal|showRegenerateModal|disableTwoFactor\(|regenerateRecoveryCodes\(/)
  assert.match(composable, /\/api\/bff\/auth\/2fa\/sensitive\/start/)
  assert.match(composable, /\/api\/bff\/auth\/2fa\/sensitive\/password/)
  assert.match(composable, /\/api\/bff\/auth\/2fa\/sensitive\/finalize/)
  assert.match(composable, /\/api\/bff\/auth\/2fa\/sensitive\/cancel/)
  assert.match(modal, /type ModalStep = 'starting' \| 'factor'/)
  assert.match(modal, /step\.value = 'error'/)
  assert.match(modal, /v-else-if="step === 'factor'"/)
  assert.match(modal, /step\.value = 'factor'/)
  assert.doesNotMatch(modal, /password\.value|verifySensitiveReauthPassword|current-password/)
  assert.match(modal, /resetSensitiveState\(\)/)
})

test('startup skeleton is not rendered while the modal is closing', () => {
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')

  assert.match(modal, /:aria-busy="open && isStarting"/)
  assert.match(modal, /<div v-if="open && step === 'starting'"[^>]*role="status"/)
})

test('modal title stays on the active step while closing', () => {
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')

  assert.match(modal, /const closingModalTitle = ref<string \| null>\(null\)/)
  assert.match(modal, /const modalTitle = computed\(\(\) => \(!open\.value \? closingModalTitle\.value : null\) \?\? \(/)
  assert.match(modal, /: step\.value === 'factor'/)
  assert.match(modal, /closingModalTitle\.value = modalTitle\.value/)
})

test('modal body stays mounted until the UModal leave transition completes', () => {
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')

  assert.match(modal, /const isClosing = ref\(false\)/)
  assert.match(modal, /const isBusy = computed\(\(\) => isClosing\.value \|\|/)
  assert.match(modal, /function beginClosing\(\): void \{[\s\S]*?open\.value = false[\s\S]*?\}/)
  assert.match(modal, /function finishClosing\(\): void \{[\s\S]*?resetSensitiveState\(\)[\s\S]*?\}/)
  assert.match(modal, /@after:leave="finishClosing"/)
  assert.match(modal, /else if \(isClosing\.value\) \{[\s\S]*?after:leave/)

  const cancelBody = modal.match(/async function cancelAndClose\(\): Promise<void> \{([\s\S]*?)\n\}/)?.[1] ?? ''
  assert.doesNotMatch(cancelBody, /resetSensitiveState\(\)/)
})

test('OTP behavior retains grouped spacing and exactly-once sixth-digit submission', () => {
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')

  assert.match(modal, /'me-1 sm:me-2': index === 3/)
  assert.match(modal, /@paste="handleAuthenticatorPaste/)
  assert.match(modal, /@keydown="preventAuthenticatorKey/)
  assert.match(modal, /lastAutoSubmittedRevision === authenticatorEditRevision/)
  assert.match(modal, /lastAutoSubmittedRevision = authenticatorEditRevision/)
  assert.match(modal, /void submitFactor\(\)/)
  assert.match(modal, /box-shadow: none !important;/)
  assert.match(modal, /outline: 2px solid var\(--color-link-focus\) !important;/)
  assert.doesNotMatch(modal, /reauth-recovery-input :deep\(input:focus\)/)
  assert.doesNotMatch(modal, /ring-0 shadow-none focus:ring-0 focus-visible:ring-0/)
  assert.doesNotMatch(modal, /\.code-entry\s*\{[\s\S]*?background:/)
  assert.match(modal, /border: 1px solid var\(--color-border-input\) !important;/)
  assert.match(modal, /background-color: var\(--color-surface\) !important;/)
})

test('opaque challenge handle is owned by a scoped HttpOnly Secure cookie', () => {
  const cookie = readRepoSource('apps/web/server/utils/sensitive-reauth-cookie.ts')
  const start = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/start.post.ts')
  const password = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/password.post.ts')
  const finalize = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/finalize.post.ts')

  assert.match(cookie, /httpOnly: true/)
  assert.match(cookie, /sameSite: 'lax'/)
  assert.match(cookie, /secure: true/)
  assert.match(cookie, /path: SENSITIVE_REAUTH_COOKIE_PATH/)
  assert.match(cookie, /SENSITIVE_REAUTH_COOKIE_MAX_AGE = 300/)
  assert.match(cookie, /SENSITIVE_REAUTH_MUTATION_COOKIE_MAX_AGE = 1_800/)
  assert.match(start, /setSensitiveReauthAccessCookie\(event, challengeId\)/)
  assert.match(start, /setSensitiveReauthCookie\(event, challengeId\)/)
  assert.match(start, /return \{ step: data\.step \}/)
  assert.match(password, /getSensitiveReauthCookie\(event\)/)
  assert.match(finalize, /getSensitiveReauthCookie\(event\)/)
  assert.match(finalize, /clearSensitiveReauthCookie\(event\)/)
  assert.match(password, /purpose === 'access'/)
  assert.match(password, /clearSensitiveReauthAccessCookie/)
  assert.match(password, /clearSensitiveReauthCookie/)
  assert.match(
    password,
    /statusMessage === AuthErrorCode\.CHALLENGE_INVALID[\s\S]*?clearSelectedSensitiveCookie\(event, accessPurpose\)[\s\S]*?BffErrorCode\.SENSITIVE_TRANSACTION_EXPIRED/,
  )
  assert.match(password, /isSessionLossCode\(statusMessage\)[\s\S]*?clearSelectedSensitiveCookie\(event, accessPurpose\)/)
  assert.doesNotMatch(password, /AuthErrorCode\.VALIDATION_ERROR[\s\S]*?clearSelectedSensitiveCookie/)
  assert.doesNotMatch(password, /AuthErrorCode\.RATE_LIMITED[\s\S]*?clearSelectedSensitiveCookie/)
  assert.doesNotMatch(password, /return \{[^}]*challenge_id/)
  assert.match(start, /getSensitiveReauthAccessCookie\(event\)/)
  assert.match(start, /access_grant_id: accessGrantId/)
  assert.match(modalSource(), /cancelSensitiveReauth\('mutation'\)/)
  assert.doesNotMatch(modalSource(), /challenge_id|sensitiveReauthCookie|document\.cookie/)
})

test('sensitive BFF routes map AuthServer errors before overlapping BFF codes', () => {
  const routePaths = [
    'apps/web/server/api/bff/auth/2fa/sensitive/start.post.ts',
    'apps/web/server/api/bff/auth/2fa/sensitive/password.post.ts',
    'apps/web/server/api/bff/auth/2fa/sensitive/access.get.ts',
    'apps/web/server/api/bff/auth/2fa/sensitive/finalize.post.ts',
    'apps/web/server/api/bff/auth/2fa/sensitive/cancel.post.ts',
    'apps/web/server/api/bff/auth/2fa/sensitive/access/end.post.ts',
  ]

  for (const relativePath of routePaths) {
    const source = readRepoSource(relativePath)
    const authBranch = source.indexOf('if (isAuthErrorCode(')
    const bffGuard = source.indexOf('Object.values(BffErrorCode).includes(')

    assert.notEqual(authBranch, -1, relativePath)
    assert.notEqual(bffGuard, -1, relativePath)
    assert.ok(authBranch < bffGuard, `${relativePath} must map AuthServer errors first`)
    assert.match(source, /mapAuthErrorToBff\(/, relativePath)
  }

  const errors = readRepoSource('apps/web/server/utils/errors.ts')
  assert.match(
    errors,
    /case AuthErrorCode\.SERVER_ERROR:[\s\S]*bffCode: BffErrorCode\.UPSTREAM_AUTH_ERROR, status: 503/,
  )
  assert.match(
    errors,
    /case AuthErrorCode\.TWO_FACTOR_VISIT_REQUIRED:[\s\S]*bffCode: BffErrorCode\.TWO_FACTOR_VISIT_REQUIRED, status: 403/,
  )
})

test('legacy direct BFF routes are retired', () => {
  assert.equal(existsSync(resolve(REPO_ROOT, 'apps/web/server/api/bff/auth/2fa/disable.post.ts')), false)
  assert.equal(existsSync(resolve(REPO_ROOT, 'apps/web/server/api/bff/auth/2fa/recovery-codes/regenerate.post.ts')), false)

  const router = readRepoSource('apps/api/src/modules/two_factor/mod.rs')
  assert.doesNotMatch(router, /\/auth\/2fa\/disable/)
  assert.doesNotMatch(router, /\/auth\/2fa\/recovery-codes\/regenerate/)
})

test('database and finalizer bind challenge to session/action and commit factor consumption atomically', () => {
  const migration = readRepoSource('apps/api/migrations/20260905000001_sensitive_reauth_challenges.up.sql')
  const repository = readRepoSource('apps/api/src/modules/two_factor/repository.rs')
  const service = readRepoSource('apps/api/src/modules/two_factor/service.rs')

  for (const field of ['id', 'user_id', 'session_id', 'action', 'password_required', 'password_verified_at', 'expires_at', 'used_at', 'failed_attempts']) {
    assert.match(migration, new RegExp(`\\b${field}\\b`))
  }
  assert.match(migration, /disable_two_factor/)
  assert.match(migration, /regenerate_recovery_codes/)
  assert.match(repository, /user_id = \$2 AND session_id = \$3/)
  assert.match(repository, /expires_at > NOW\(\) AND used_at IS NULL/)
  assert.match(repository, /FOR UPDATE/)
  assert.match(repository, /password_proof_source_challenge_id/)
  assert.match(service, /find_verified_sensitive_reauth_access_for_update/)
  assert.match(service, /password_verified_at/)
  assert.match(service, /SENSITIVE_REAUTH_TTL_SECONDS/)
  assert.match(service, /Some\(access_grant\.id\),\s*visit_expires_at/s)
  assert.doesNotMatch(service, /Duration::seconds\(SENSITIVE_REAUTH_TTL_SECONDS\)\)\s*\.min\(visit_expires_at\)/)
  assert.match(repository, /used_at IS NULL/)
  assert.match(service, /let action = parse_sensitive_action\(&challenge\.action\)/)
  assert.match(service, /repository::consume_recovery_code\(/)
  assert.match(service, /let recovery_codes = match action/)
  assert.match(service, /repository::mark_sensitive_reauth_used\(&mut \*tx, challenge_id\)/)
  assert.match(service, /tx\.commit\(\)\.await\?/)
})

test('an enabled authenticator cannot be replaced through enrollment without sensitive re-authentication', () => {
  const service = readRepoSource('apps/api/src/modules/two_factor/service.rs')
  const repository = readRepoSource('apps/api/src/modules/two_factor/repository.rs')

  assert.match(service, /pub async fn enroll\(/)
  assert.match(service, /TOTP is already enabled; disable it with re-authentication before enrolling a new authenticator/)
  assert.match(service, /pub async fn confirm\(/)
  assert.match(repository, /totp_enabled_at IS NULL/)
  assert.match(repository, /WHERE EXISTS \(/)
  assert.match(repository, /SELECT 1 FROM users/)
  assert.match(repository, /set_user_totp_enabled[\s\S]*WHERE id = \$2 AND totp_enabled_at IS NULL/)
})

function modalSource(): string {
  return readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')
}
