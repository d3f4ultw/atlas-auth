import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')
const REPO_ROOT = resolve(WEB_ROOT, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

function readRepoSource(relativePath: string): string {
  return readFileSync(resolve(REPO_ROOT, relativePath), 'utf8')
}

test('Add and Delete share a gated Confirm Access entry without direct navigation', () => {
  const parent = readWebSource('pages/profile/authentication/index.vue')
  const modal = readWebSource('components/profile/ConfirmAccessModal.vue')

  assert.match(parent, /const showConfirmAccessModal = ref\(false\)/)
  assert.match(parent, /showConfirmAccessModal\.value = true/)
  assert.match(parent, /<ProfileConfirmAccessModal\b/)
  assert.match(parent, /@completed="handleAccessCompleted"/)
  const buttonHandler = parent.match(/async function handleButton\(\)[\s\S]*?\n\}/)?.[0] ?? ''
  assert.doesNotMatch(buttonHandler, /navigateTo\('\/profile\/authentication\/two-factor'\)/)

  assert.match(modal, /profile\.authentication\.twoFactor\.confirmAccess/)
  assert.match(modal, /startSensitiveReauth\('accessTwoFactorManagement'\)/)
  assert.match(modal, /verifySensitiveReauthPassword\(password\.value, 'access'\)/)
  assert.match(modal, /result\.step !== 'access'/)
  assert.match(modal, /emit\('completed'\)/)
  assert.match(modal, /password\.value = ''/)
  assert.match(modal, /cancelSensitiveReauth\('access'\)/)
  assert.doesNotMatch(modal, /finalizeSensitiveReauth|<UPinInput|one-time-code|code-digit/)
})

test('the Two-Factor route uses a blocking access middleware', () => {
  const page = readWebSource('pages/profile/authentication/two-factor.vue')
  const middleware = readWebSource('middleware/two-factor-access.ts')
  const composable = readWebSource('composables/useTwoFactor.ts')

  assert.match(page, /middleware: \['auth', 'two-factor-access'\]/)
  assert.match(middleware, /useRequestFetch\(\)/)
  assert.match(middleware, /\$fetch/)
  assert.match(middleware, /api\/bff\/auth\/2fa\/sensitive\/access/)
  assert.match(middleware, /navigateTo\('\/profile\/authentication', \{ replace: true \}\)/)
  assert.match(composable, /validateSensitiveReauthAccess/)
  assert.match(composable, /credentials: 'same-origin'/)
  assert.doesNotMatch(middleware, /localStorage|sessionStorage|passwordVerified|query\./)
})

test('BFF access validation keeps the handle server-side and fails closed', () => {
  const access = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/access.get.ts')
  const start = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/start.post.ts')
  const cookie = readRepoSource('apps/web/server/utils/sensitive-reauth-cookie.ts')

  assert.match(access, /requireSession\(event\)/)
  assert.match(access, /getSensitiveReauthAccessCookie\(event\)/)
  assert.match(access, /withTokenRefresh\(event, session/)
  assert.match(access, /callAuthServer\(event, '\/auth\/2fa\/sensitive\/access'/)
  assert.match(access, /method: 'POST'/)
  assert.match(access, /expectNoData: true/)
  assert.match(access, /TWO_FACTOR_ACCESS_REQUIRED/)
  assert.match(access, /clearSensitiveReauthAccessCookie\(event\)/)
  assert.match(start, /accessTwoFactorManagement: 'access_two_factor_management'/)
  assert.match(start, /getSensitiveReauthAccessCookie\(event\)/)
  assert.match(start, /access_grant_id: accessGrantId/)
  assert.match(start, /setSensitiveReauthAccessCookie\(event, data\.challenge_id\)/)
  assert.match(start, /setSensitiveReauthCookie\(event, data\.challenge_id\)/)
  assert.match(cookie, /httpOnly: true/)
  assert.match(cookie, /sameSite: 'lax'/)
  assert.match(cookie, /secure: true/)
  assert.match(cookie, /SENSITIVE_REAUTH_COOKIE_PATH = '\/'/)
  assert.match(cookie, /SENSITIVE_REAUTH_ACCESS_COOKIE_SUFFIX = '\.access'/)
  assert.match(cookie, /getSensitiveReauthAccessCookie/)
  assert.match(cookie, /SENSITIVE_REAUTH_COOKIE_MAX_AGE = 300/)
  assert.match(cookie, /SENSITIVE_REAUTH_MUTATION_COOKIE_MAX_AGE = 1_800/)
  assert.doesNotMatch(access, /challenge_id.*readBody|readBody.*challenge_id/)
})

test('password BFF selects the purpose-specific server cookie', () => {
  const password = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/password.post.ts')
  const cancel = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/cancel.post.ts')
  const composable = readWebSource('composables/useTwoFactor.ts')

  assert.match(password, /getSensitiveReauthAccessCookie\(event\)/)
  assert.match(password, /getSensitiveReauthCookie\(event\)/)
  assert.match(password, /purpose === 'access'/)
  assert.match(password, /body: \{ challenge_id: challengeId, password: body\.password \}/)
  assert.match(cancel, /body\.purpose === 'access'/)
  assert.match(cancel, /clearSensitiveReauthAccessCookie/)
  assert.match(cancel, /clearSensitiveReauthCookie/)
  assert.match(composable, /purpose: SensitiveReauthPurpose = 'mutation'/)
  assert.match(composable, /body: \{ password, purpose \}/)
})

test('AuthServer access state is action-bound, password-bound, session-bound, and non-consuming', () => {
  const dto = readRepoSource('apps/api/src/modules/two_factor/dto.rs')
  const router = readRepoSource('apps/api/src/modules/two_factor/mod.rs')
  const service = readRepoSource('apps/api/src/modules/two_factor/service.rs')
  const repository = readRepoSource('apps/api/src/modules/two_factor/repository.rs')
  const migration = readRepoSource('apps/api/migrations/20260906000001_sensitive_reauth_page_access.up.sql')
  const lineageMigration = readRepoSource('apps/api/migrations/20260906000002_sensitive_reauth_proof_lineage.up.sql')

  assert.match(dto, /AccessTwoFactorManagement/)
  assert.match(dto, /SensitiveReauthStep \{[\s\S]*?Access/)
  assert.match(router, /\/auth\/2fa\/sensitive\/access/)
  assert.match(router, /validate_sensitive_reauth_access/)
  assert.match(service, /a local password is required to confirm access/)
  assert.match(service, /SensitiveReauthStep::Access/)
  assert.match(service, /if matches!\(action, SensitiveReauthAction::AccessTwoFactorManagement\)/)
  assert.match(service, /page-access grant is proof of entry only/)
  assert.match(repository, /has_active_sensitive_reauth_visit/)
  assert.match(repository, /password_verified_at IS NOT NULL/)
  assert.match(repository, /visit_expires_at > NOW\(\) AND used_at IS NULL/)
  assert.match(repository, /user_id = \$2 AND session_id = \$3/)
  assert.match(migration, /access_two_factor_management/)
  assert.match(lineageMigration, /password_proof_source_challenge_id/)
  assert.match(lineageMigration, /REFERENCES sensitive_reauth_challenges \(id\) ON DELETE CASCADE/)
  const visitMigration = readRepoSource('apps/api/migrations/20260906000003_sensitive_reauth_visit_state.up.sql')
  assert.match(visitMigration, /visit_expires_at/)
  assert.match(service, /SENSITIVE_REAUTH_VISIT_TTL_SECONDS: i64 = 1_800/)
  assert.match(service, /TwoFactorVisitRequired/)
})

test('existing mutation re-auth remains factor-bound', () => {
  const modal = readWebSource('components/profile/SensitiveTwoFactorReauthModal.vue')
  const page = readWebSource('pages/profile/authentication/two-factor.vue')
  const composable = readWebSource('composables/useTwoFactor.ts')
  const service = readRepoSource('apps/api/src/modules/two_factor/service.rs')

  assert.match(page, /openSensitiveReauth\('disableTwoFactor'\)/)
  assert.match(page, /openSensitiveReauth\('regenerateRecoveryCodes'\)/)
  assert.match(modal, /finalizeSensitiveReauth\(code\)/)
  assert.match(modal, /type ModalStep = 'starting' \| 'factor'/)
  assert.doesNotMatch(modal, /verifySensitiveReauthPassword|autocomplete="current-password"/)
  assert.match(composable, /\/api\/bff\/auth\/2fa\/sensitive\/finalize/)
  assert.match(service, /SensitiveReauthAction::AccessTwoFactorManagement[\s\S]*?return Err\(invalid_sensitive_challenge\(\)\)/)
})
