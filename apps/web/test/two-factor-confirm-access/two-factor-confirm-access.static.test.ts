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
  const submit = modal.match(/async function submitPassword\(\)[\s\S]*?\n\}\n\nasync function cancelAndClose/)?.[0] ?? ''

  assert.match(parent, /const showConfirmAccessModal = ref\(false\)/)
  assert.match(parent, /showConfirmAccessModal\.value = true/)
  assert.match(parent, /<ProfileConfirmAccessModal\b/)
  assert.match(parent, /@completed="handleAccessCompleted"/)
  const buttonHandler = parent.match(/async function handleButton\(\)[\s\S]*?\n\}/)?.[0] ?? ''
  assert.doesNotMatch(buttonHandler, /navigateTo\('\/profile\/authentication\/two-factor'\)/)

  assert.match(modal, /profile\.authentication\.twoFactor\.confirmAccess/)
  assert.match(modal, /startSensitiveReauth\('accessTwoFactorManagement'\)/)
  assert.match(submit, /if \(!challengeActive\.value\)/)
  assert.match(submit, /const startResult = await startSensitiveReauth\('accessTwoFactorManagement'\)/)
  assert.match(submit, /const result = await verifySensitiveReauthPassword\(submittedPassword, 'access'\)/)
  assert.ok(submit.indexOf('startSensitiveReauth') < submit.indexOf('verifySensitiveReauthPassword'))
  assert.match(modal, /result\.step !== 'access'/)
  assert.match(modal, /emit\('completed'\)/)
  assert.match(modal, /password\.value = ''/)
  assert.match(modal, /cancelSensitiveReauth\('access'\)/)
  assert.doesNotMatch(modal, /finalizeSensitiveReauth|<UPinInput|one-time-code|code-digit/)
})

test('Authentication page reuses shared auth/me and gates Confirm Access on presentation readiness', () => {
  const parent = readWebSource('pages/profile/authentication/index.vue')
  const authMe = readWebSource('composables/useAuthMe.ts')

  assert.match(parent, /const authMeState = useAuthMe\(\)/)
  assert.match(parent, /await Promise\.all\([\s\S]*authMeState\.ready/)
  assert.match(parent, /authMeData\.value\?\.user\?\.has_password/)
  assert.match(parent, /hasPassword === true\) return 'password'/)
  assert.match(parent, /hasPassword === false\) return 'google'/)
  assert.match(parent, /const pageIsReady = computed\(/)
  assert.match(parent, /:disabled="buttonDisabled"/)
  assert.match(parent, /v-if="confirmAccessMethod"/)
  assert.match(parent, /:presentation="confirmAccessMethod"/)
  assert.match(authMe, /export const AUTH_ME_KEY = 'auth-me'/)
  assert.match(authMe, /key: AUTH_ME_KEY/)
  assert.equal((parent.match(/useAuthMe\(\)/g) ?? []).length, 1)
})

test('Local Confirm Access prepares only after Continue and keeps retry state authoritative', () => {
  const modal = readWebSource('components/profile/ConfirmAccessModal.vue')
  const submit = modal.match(/async function submitPassword\(\)[\s\S]*?\n\}\n\nasync function cancelAndClose/)?.[0] ?? ''
  const begin = modal.match(/async function begin\(\)[\s\S]*?\n\}\n\nwatch\(open/)?.[0] ?? ''
  const canSubmit = modal.match(/const canSubmit = computed\([\s\S]*?password\.value\.length > 0\)/)?.[0] ?? ''

  assert.match(modal, /presentation: ConfirmAccessPresentation/)
  assert.match(modal, /const step = ref<ModalStep>\(props\.presentation\)/)
  assert.match(begin, /if \(props\.presentation === 'password'\) return/)
  assert.doesNotMatch(begin, /isPreparingLocalChallenge/)
  assert.doesNotMatch(modal, /step === 'starting'|<USkeleton/)
  assert.match(modal, /v-if="step === 'google'"/)
  assert.match(modal, /v-else-if="step === 'password'"/)
  assert.doesNotMatch(canSubmit, /challengeActive/)
  assert.match(canSubmit, /step\.value === 'password'/)
  assert.match(canSubmit, /password\.value\.length > 0/)
  assert.match(modal, /:loading="isPasswordSubmitting"/)
  assert.match(submit, /const currentRun = \+\+startRun/)
  assert.match(submit, /const submittedPassword = password\.value/)
  assert.match(submit, /if \(!canSubmit\.value \|\| isBusy\.value\) return/)
  assert.match(submit, /challengeActive\.value = true/)
  assert.match(submit, /if \(code === 'SENSITIVE_TRANSACTION_EXPIRED'/)
  assert.match(submit, /challengeActive\.value = false[\s\S]*password\.value = ''/)
  assert.doesNotMatch(modal, /startSensitiveReauth\([^)]*presentation/)
})

test('Google provider confirmation starts only after the explicit CTA', () => {
  const modal = readWebSource('components/profile/ConfirmAccessModal.vue')
  const begin = modal.match(/async function begin\(\)[\s\S]*?\n\}\n\nwatch\(open/)?.[0] ?? ''
  const google = modal.match(/async function continueWithGoogle\(\)[\s\S]*?\n\}\n\nasync function submitPassword/)?.[0] ?? ''

  assert.doesNotMatch(begin, /startSensitiveGoogleReauth\(\)/)
  assert.match(google, /startSensitiveGoogleReauth\(\)/)
  assert.match(modal, /continueWithGoogle/)
})

test('Google CTA stays busy through successful navigation and resets only on failure', () => {
  const modal = readWebSource('components/profile/ConfirmAccessModal.vue')
  const google = modal.match(/async function continueWithGoogle\(\)[\s\S]*?\n\}\n\nasync function submitPassword/)?.[0] ?? ''
  const startIndex = google.indexOf('const result = await startSensitiveGoogleReauth()')
  const navigationIndex = google.indexOf('window.location.assign(result.authorization_url)')
  const resetIndex = google.indexOf('isGoogleSubmitting.value = false')

  assert.match(modal, /const isGoogleSubmitting = ref\(false\)/)
  assert.match(google, /if \(step\.value !== 'google' \|\| isBusy\.value\) return/)
  assert.match(google, /isGoogleSubmitting\.value = true/)
  assert.match(google, /window\.location\.assign\(result\.authorization_url\)/)
  assert.match(google, /catch \(error\)[\s\S]*isGoogleSubmitting\.value = false/)
  assert.doesNotMatch(google, /finally/)
  assert.ok(startIndex >= 0)
  assert.ok(navigationIndex > startIndex)
  assert.ok(resetIndex > navigationIndex)
  assert.match(modal, /:loading="isGoogleSubmitting"/)
  assert.match(modal, /:disabled="isBusy"/)
  assert.doesNotMatch(modal, /step === 'starting'|<USkeleton/)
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
  assert.match(start, /const challengeId = data\.challenge_id/)
  assert.match(start, /setSensitiveReauthAccessCookie\(event, challengeId\)/)
  assert.match(start, /setSensitiveReauthCookie\(event, challengeId\)/)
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
  assert.match(password, /clearSensitiveReauthAccessCookie/)
  assert.match(password, /clearSensitiveReauthCookie/)
  assert.match(
    password,
    /statusMessage === AuthErrorCode\.CHALLENGE_INVALID[\s\S]*?clearSelectedSensitiveCookie\(event, accessPurpose\)[\s\S]*?BffErrorCode\.SENSITIVE_TRANSACTION_EXPIRED/,
  )
  assert.match(password, /isSessionLossCode\(statusMessage\)[\s\S]*?clearSelectedSensitiveCookie\(event, accessPurpose\)/)
  assert.doesNotMatch(password, /AuthErrorCode\.RATE_LIMITED[\s\S]*?clearSelectedSensitiveCookie/)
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
  assert.match(service, /provider reauthentication is required/)
  assert.match(service, /SensitiveReauthStep::Access/)
  assert.match(service, /SensitiveReauthStep::Google/)
  assert.match(service, /find_by_user_and_provider_for_update/)
  assert.match(service, /if matches!\(action, SensitiveReauthAction::AccessTwoFactorManagement\)/)
  assert.match(service, /page-access grant is proof of entry only/)
  assert.match(repository, /has_active_sensitive_reauth_visit/)
  assert.match(repository, /proof_method IN \('local_password', 'google_oidc'\)/)
  assert.match(repository, /proof_verified_at IS NOT NULL/)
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

test('Google-only Confirm Access uses a dedicated server-owned OIDC transaction', () => {
  const modal = readWebSource('components/profile/ConfirmAccessModal.vue')
  const composable = readWebSource('composables/useTwoFactor.ts')
  const start = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/google/start.post.ts')
  const callback = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/google/callback.get.ts')
  const cookie = readRepoSource('apps/web/server/utils/sensitive-google-reauth-cookie.ts')
  const diagnostics = readRepoSource('apps/web/server/utils/sensitive-google-reauth-diagnostics.ts')
  const oauth = readRepoSource('apps/api/src/modules/oauth/sensitive.rs')
  const oidc = readRepoSource('apps/api/src/modules/oauth/oidc.rs')
  const migration = readRepoSource('apps/api/migrations/20260918000001_sensitive_google_oidc_reauth.up.sql')

  assert.match(modal, /continueWithGoogle/)
  assert.match(modal, /startSensitiveGoogleReauth\(\)/)
  assert.match(composable, /\/api\/bff\/auth\/2fa\/sensitive\/google\/start/)
  assert.match(start, /httpOnly: true|setSensitiveGoogleReauthCookies/)
  assert.match(start, /transaction_id/)
  assert.match(callback, /clearSensitiveGoogleReauthCookies/)
  assert.match(callback, /setSensitiveReauthAccessVisitCookie/)
  assert.match(cookie, /google-proof/)
  assert.match(cookie, /google-transaction/)
  assert.match(migration, /sensitive_oidc_reauth_transactions/)
  assert.match(oauth, /hash_state/)
  assert.match(oauth, /consume_sensitive_oidc_reauth_transaction/)
  assert.match(oauth, /sensitive_exchange_code/)
  assert.match(oauth, /linked_account\.provider_account_id != verified_subject/)
  assert.match(oauth, /create_google_oidc_access_grant/)
  assert.doesNotMatch(oauth, /link_or_create_user|create_oauth_account|update_provider_identity/)
  assert.match(oidc, /add_extra_param\("prompt", "select_account"\)/)
  assert.match(oidc, /prompt_select_account_present/)
  assert.match(oidc, /login_hint_present/)
  assert.doesNotMatch(oidc, /add_extra_param\("max_age"/)
  assert.doesNotMatch(oidc, /auth_time/)
  assert.doesNotMatch(oidc, /login_hint.*add_extra_param/)
  assert.match(oauth, /verify_id_token_for_sensitive\([\s\S]*?&transaction\.nonce[\s\S]*?correlation_id/)
  assert.doesNotMatch(oauth, /auth_time_missing|auth_time_stale|auth_time_future/)
  assert.match(oauth, /let proof_verified_at = Utc::now\(\)/)
  assert.match(start, /X-Correlation-Id/)
  assert.match(callback, /X-Correlation-Id/)
  for (const event of [
    'google_sensitive_account_confirmation.start',
    'google_sensitive_account_confirmation.transaction_created',
    'google_sensitive_account_confirmation.callback_received',
    'google_sensitive_account_confirmation.transaction_valid',
    'google_sensitive_account_confirmation.code_exchange_ok',
    'google_sensitive_account_confirmation.id_token_valid',
    'google_sensitive_account_confirmation.subject_match',
    'google_sensitive_account_confirmation.grant_created',
  ]) {
    assert.match(oauth, new RegExp(event.replaceAll('.', '\\.')))
  }
  for (const event of [
    'bff.google_sensitive_account_confirmation.start',
    'bff.google_sensitive_account_confirmation.callback',
    'bff.google_sensitive_account_confirmation.authserver_success',
    'bff.google_sensitive_account_confirmation.authserver_failure',
    'bff.google_sensitive_account_confirmation.redirect',
  ]) {
    assert.match(diagnostics + start + callback, new RegExp(event.replaceAll('.', '\\.')))
  }
  assert.match(diagnostics, /callback_class: 'sensitive'/)
  assert.match(callback, /callback_success: true/)
  assert.match(callback, /emitted_status_code: 302/)
  assert.match(callback, /location_path_category: destination/)
  assert.doesNotMatch(diagnostics, /authorization_url|browserProof|transactionId|id_token|access_token|refresh_token|nonce|pkce_verifier|raw_state/i)
})

test('sensitive callback keeps its fixed management destination separate from ordinary post-login routing', () => {
  const callback = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/google/callback.get.ts')
  const ordinary = readRepoSource('apps/web/server/api/bff/auth/oauth/google/callback.get.ts')

  assert.match(callback, /redirect\('\/profile\/authentication\/two-factor', 'two_factor', 'authserver_success', true\)/)
  assert.doesNotMatch(callback, /resolve(?:Requested)?PostAuthRoute|postAuthRoute|DEFAULT_POST_AUTH_ROUTE|['"]\/dashboard['"]|finalizeBffSession/)
  assert.match(ordinary, /resolveRequestedPostAuthRoute\(returnTo, runtimeConfig\.public\.postAuthRoute\)/)
  assert.match(ordinary, /sendRedirect\(event, postAuthRoute, 302\)/)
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
