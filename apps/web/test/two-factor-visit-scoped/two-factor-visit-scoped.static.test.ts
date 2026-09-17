import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')
const REPO_ROOT = resolve(WEB_ROOT, '..', '..')

function readRepoSource(relativePath: string): string {
  return readFileSync(resolve(REPO_ROOT, relativePath), 'utf8')
}

test('access promotion has a separate bounded visit deadline', () => {
  const migration = readRepoSource('apps/api/migrations/20260906000003_sensitive_reauth_visit_state.up.sql')
  const repository = readRepoSource('apps/api/src/modules/two_factor/repository.rs')
  const service = readRepoSource('apps/api/src/modules/two_factor/service.rs')

  assert.match(migration, /visit_expires_at TIMESTAMPTZ NULL/)
  assert.match(migration, /visit_expires_action_check/)
  assert.match(migration, /sensitive_reauth_challenges_access_visit_idx/)
  assert.match(repository, /pub visit_expires_at: Option<DateTime<Utc>>/)
  assert.match(repository, /has_active_sensitive_reauth_visit/)
  assert.match(repository, /visit_expires_at > NOW\(\)/)
  assert.match(service, /SENSITIVE_REAUTH_TTL_SECONDS: i64 = 300/)
  assert.match(service, /SENSITIVE_REAUTH_VISIT_TTL_SECONDS: i64 = 1_800/)
  assert.match(service, /Some\(access_grant\.id\),\s*visit_expires_at/s)
  assert.doesNotMatch(service, /Duration::seconds\(SENSITIVE_REAUTH_TTL_SECONDS\)\)\s*\.min\(visit_expires_at\)/)
  assert.match(service, /visit_expires_at = if matches!\(action, SensitiveReauthAction::AccessTwoFactorManagement\)/)
  assert.match(service, /AppError::TwoFactorVisitRequired/)
})

test('mutation start and finalization require server-side visit lineage', () => {
  const service = readRepoSource('apps/api/src/modules/two_factor/service.rs')
  const start = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/start.post.ts')
  const finalize = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/finalize.post.ts')
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')

  assert.match(service, /access_grant_id\.ok_or\(AppError::TwoFactorVisitRequired\)/)
  assert.match(service, /find_verified_sensitive_reauth_access_for_update/)
  assert.match(service, /password_proof_source_challenge_id/)
  assert.match(service, /let Some\(_source\) = source else/)
  assert.match(start, /getSensitiveReauthAccessCookie\(event\)/)
  assert.match(start, /access_grant_id: accessGrantId/)
  assert.match(finalize, /getSensitiveReauthCookie\(event\)/)
  assert.match(modal, /type ModalStep = 'starting' \| 'factor'/)
  assert.match(modal, /visitRequired/)
  assert.match(modal, /closeForVisitRequired/)
  assert.doesNotMatch(modal, /verifySensitiveReauthPassword|current-password|password\.value/)
  assert.doesNotMatch(modal, /skipPassword|passwordVerified|localStorage|sessionStorage/)
})

test('access and mutation cookies have distinct lifecycle owners', () => {
  const cookie = readRepoSource('apps/web/server/utils/sensitive-reauth-cookie.ts')
  const accessEnd = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/access/end.post.ts')
  const endHelper = readRepoSource('apps/web/server/utils/end-two-factor-management-visit.ts')
  const plugin = readRepoSource('apps/web/plugins/two-factor-management-visit.client.ts')
  const serverMiddleware = readRepoSource('apps/web/server/middleware/two-factor-management-visit.ts')

  assert.match(cookie, /SENSITIVE_REAUTH_ACCESS_COOKIE_SUFFIX = '\.access'/)
  assert.match(cookie, /httpOnly: true/)
  assert.match(cookie, /sameSite: 'lax'/)
  assert.match(cookie, /secure: true/)
  assert.match(cookie, /maxAge: SENSITIVE_REAUTH_ACCESS_VISIT_MAX_AGE/)
  assert.match(accessEnd, /requireOrigin\(event\)/)
  assert.match(accessEnd, /endTwoFactorManagementVisit\(event\)/)
  assert.match(endHelper, /getSensitiveReauthAccessCookie\(event\)/)
  assert.match(endHelper, /clearSensitiveReauthAccessCookie\(event\)/)
  assert.match(endHelper, /access\/end/)
  assert.match(plugin, /router\.beforeEach/)
  assert.match(plugin, /isTwoFactorManagementPath\(from\.path\)/)
  assert.match(plugin, /access\/end/)
  assert.match(plugin, /event\.persisted/)
  assert.match(serverMiddleware, /isTwoFactorManagementPath\(rawPath\)/)
  assert.match(serverMiddleware, /rawPath\.startsWith\('\/api\/'\)/)
  assert.match(serverMiddleware, /text\/html/)
})

test('the protected route still validates the visit during SSR and client navigation', () => {
  const page = readRepoSource('apps/web/pages/profile/authentication/two-factor.vue')
  const guard = readRepoSource('apps/web/middleware/two-factor-access.ts')
  const access = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/access.get.ts')

  assert.match(page, /middleware: \['auth', 'two-factor-access'\]/)
  assert.match(guard, /useRequestFetch\(\)/)
  assert.match(guard, /\$fetch/)
  assert.match(guard, /navigateTo\('\/profile\/authentication', \{ replace: true \}\)/)
  assert.match(access, /getSensitiveReauthAccessCookie\(event\)/)
  assert.match(access, /withTokenRefresh\(event, session/)
  assert.match(access, /callAuthServer\(event, '\/auth\/2fa\/sensitive\/access'/)
  assert.doesNotMatch(guard, /passwordVerified|localStorage|sessionStorage|query\./)
})
