import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'
import { resolveSensitiveCookieName } from '../../server/utils/auth-challenge-cookie'
import { extractFunctionBody, transpileTs } from '../logout-session-sync/helpers'

const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..', '..')

function readRepoSource(relativePath: string): string {
  return readFileSync(resolve(REPO_ROOT, relativePath), 'utf8')
}

test('password-update factor flow uses a fixed action and never exposes the challenge handle', () => {
  const page = readRepoSource('apps/web/pages/profile/password/index.vue')
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')
  const composable = readRepoSource('apps/web/composables/useTwoFactor.ts')

  assert.match(page, /refreshTwoFactorStatus/)
  assert.match(page, /action="accessPasswordUpdate"/)
  assert.match(modal, /const isPasswordUpdate = computed\(\(\) => props\.action === 'accessPasswordUpdate'\)/)
  assert.match(modal, /isPasswordUpdate\.value\s*\n\s*\? t\('profile\.authentication\.twoFactor\.reauth\.title'\)/)
  assert.match(modal, /finalizePasswordUpdateAccess\(code\)/)
  assert.match(modal, /cancelPasswordUpdateAccess\(\)/)
  assert.match(composable, /password-update\/start/)
  assert.match(composable, /password-update\/finalize/)
  assert.match(composable, /password-update\/cancel/)
  assert.doesNotMatch(modal, /challenge_id|document\.cookie|localStorage|sessionStorage/)
})

test('password-update route access is server-probed on SSR and client navigation', () => {
  const middleware = readRepoSource('apps/web/middleware/password-update-access.ts')
  const accessRoute = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/password-update/access.get.ts')
  const plugin = readRepoSource('apps/web/plugins/password-update-access.client.ts')

  assert.match(middleware, /useRequestFetch\(\)/)
  assert.match(middleware, /api\/bff\/auth\/2fa\/sensitive\/password-update\/access/)
  assert.match(accessRoute, /getPasswordUpdateAccessCookie\(event\)/)
  assert.match(accessRoute, /callAuthServer\(event, '\/auth\/2fa\/sensitive\/password-update\/access'/)
  assert.match(plugin, /router\.beforeEach/)
  assert.match(plugin, /addEventListener\('focus'/)
  assert.match(plugin, /addEventListener\('pageshow'/)
  assert.doesNotMatch(plugin, /\b(?:setInterval|setTimeout|unload|beforeunload)\s*\(/)
  assert.doesNotMatch(plugin, /localStorage|sessionStorage/)
})

test('password-update cookie is private, action-specific, and not product-TTL refreshed', () => {
  const cookie = readRepoSource('apps/web/server/utils/sensitive-reauth-cookie.ts')
  const start = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/password-update/start.post.ts')
  const finalize = readRepoSource('apps/web/server/api/bff/auth/2fa/sensitive/password-update/finalize.post.ts')
  const mutation = readRepoSource('apps/web/server/api/bff/auth/change-password.post.ts')

  const names = readRepoSource('apps/web/server/utils/auth-challenge-cookie.ts')
  assert.match(names, /passwordUpdate: '\.password-update'/)
  assert.match(cookie, /requireSensitiveCookieName\(event, 'passwordUpdate'\)/)
  assert.match(cookie, /httpOnly: true/)
  assert.match(cookie, /sameSite: 'lax'/)
  assert.match(cookie, /secure: true/)
  assert.match(cookie, /state: 'pending' \| 'active'/)
  assert.match(cookie, /state === 'pending'[\s\S]*maxAge: SENSITIVE_REAUTH_COOKIE_MAX_AGE/)
  assert.match(cookie, /Deliberately omit maxAge\/Expires/)
  assert.match(cookie, /setCookie\(event, name, handle, options\)/)
  assert.match(start, /const challengeId = data\.challenge_id/)
  assert.match(start, /setPasswordUpdateAccessCookie\(event, challengeId, 'pending'\)/)
  assert.match(finalize, /setPasswordUpdateAccessCookie\(event, challengeId, 'active'\)/)
  assert.match(mutation, /getPasswordUpdateAccessCookie\(event\)/)
  assert.match(mutation, /password_update_access_grant_id/)
  assert.match(mutation, /clearPasswordUpdateAccessCookie\(event\)/)
  assert.doesNotMatch(mutation, /body\.totpCode|body\.recoveryCode|totp_code:/)

  const form = readRepoSource('apps/web/components/profile/usePasswordChangeForm.ts')
  assert.match(form, /PASSWORD_UPDATE_ACCESS_REQUIRED/)
  assert.match(form, /onAccessRequired\(\)/)
})

test('route exit and full-document middleware revoke only the password-update action', () => {
  const plugin = readRepoSource('apps/web/plugins/password-update-access.client.ts')
  const middleware = readRepoSource('apps/web/server/middleware/password-update-access-exit.ts')
  const endHelper = readRepoSource('apps/web/server/utils/end-password-update-access.ts')

  assert.match(plugin, /isPasswordUpdatePath\(from\.path\)/)
  assert.match(plugin, /endGrant\(\)/)
  assert.match(plugin, /abortNavigation\(\)/)
  assert.match(middleware, /rawPath === PASSWORD_UPDATE_PATH/)
  assert.match(middleware, /isHtmlDocumentRequest\(event\)/)
  assert.match(middleware, /endPasswordUpdateAccess\(event\)/)
  assert.match(endHelper, /password-update\/access\/end/)
  assert.match(endHelper, /clearPasswordUpdateAccessCookie\(event\)/)
  assert.doesNotMatch(endHelper, /getSensitiveReauthAccessCookie|endSensitiveReauthAccess/)
})

test('final mutation accepts only server-injected grant state and keeps current password mandatory', () => {
  const bff = readRepoSource('apps/web/server/api/bff/auth/change-password.post.ts')
  const dto = readRepoSource('apps/api/src/modules/auth/dto.rs')
  const service = readRepoSource('apps/api/src/modules/auth/service.rs')
  const repository = readRepoSource('apps/api/src/modules/two_factor/repository.rs')

  assert.match(bff, /The browser never supplies this pointer/)
  assert.match(bff, /body: \{\s*current_password: body\.currentPassword,\s*new_password: body\.newPassword/)
  assert.match(dto, /password_update_access_grant_id: Option<Sensitive<Uuid>>/)
  assert.match(service, /if totp_status\.is_some\(\)/)
  assert.match(service, /ok_or\(AppError::PasswordUpdateAccessRequired\)/)
  assert.match(service, /verify_password\(&req\.current_password/)
  assert.match(service, /mark_password_update_access_used/)
  assert.match(repository, /action = 'access_password_update'/)
  assert.match(repository, /JOIN sessions s/)
  assert.match(repository, /used_at IS NULL/)
})

test('HTML exit distinguishes configuration failures from revocation failures', async () => {
  const source = readRepoSource('apps/web/server/middleware/password-update-access-exit.ts')
  const expression = transpileTs(extractFunctionBody(source, 'defineEventHandler')).trim().replace(/;$/, '')
  const navigation = { node: { req: { url: '/login' } } }

  let configuredName = 'test-sensitive'
  let revocations = 0
  let revokeFails = false
  const scope = {
    defineEventHandler: (handler: (event: typeof navigation) => Promise<void>) => handler,
    PASSWORD_UPDATE_PATH: '/profile/password/update',
    isHtmlDocumentRequest: () => true,
    useRuntimeConfig: () => ({ sensitiveReauthCookieName: configuredName }),
    resolveSensitiveCookieName,
    endPasswordUpdateAccess: async () => {
      revocations++
      if (revokeFails) throw new Error('test upstream failure')
    },
    createError: (error: { statusCode: number, statusMessage: string }) =>
      Object.assign(new Error(error.statusMessage), error),
  }
  const factory = new Function(...Object.keys(scope), `return (${expression})`)
  const handler = factory(...Object.values(scope)) as (event: typeof navigation) => Promise<void>

  await handler(navigation)
  assert.equal(revocations, 1)

  revokeFails = true
  await assert.rejects(handler(navigation), { statusCode: 503, message: 'Password-update access could not be ended' })
  assert.equal(revocations, 2)

  configuredName = 'invalid name'
  await assert.rejects(handler(navigation), { statusCode: 503, message: 'Challenge cookie configuration is missing or invalid' })
  await handler({ node: { req: { url: '/api/health' } } })
  assert.equal(revocations, 2)
})
