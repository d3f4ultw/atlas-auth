import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

test('password launcher uses a fresh server status decision for Phase 1', () => {
  const page = readWebSource('pages/profile/password/index.vue')

  assert.match(page, /refreshTwoFactorStatus/)
  assert.match(page, /twoFactorStatus\.value\.enabled/)
  assert.match(page, /navigateTo\('\/profile\/password\/update'\)/)
  assert.match(page, /<ProfileSensitiveTwoFactorReauthModal/)
  assert.match(page, /action="accessPasswordUpdate"/)
  assert.match(page, /@completed="handlePasswordAccessGranted"/)
  assert.doesNotMatch(page, /<ProfilePasswordChangeModal/)
  assert.doesNotMatch(page, /twoFactorEnabled/)
  assert.match(page, /:loading="isCheckingTwoFactor"/)
})

test('dedicated password page is protected and contains only the non-2FA form', () => {
  const page = readWebSource('pages/profile/password/update.vue')

  assert.match(page, /middleware: \['auth', 'password-update-access'\]/)
  assert.equal((page.match(/<UInput\b/g) ?? []).length, 3)
  assert.match(page, /profile\.password\.fields\.current/)
  assert.match(page, /profile\.password\.fields\.new/)
  assert.match(page, /profile\.password\.fields\.confirm/)
  assert.match(page, /profile\.password\.actions\.cancel/)
  assert.doesNotMatch(page, /verificationCode|authenticationCode|backupCode|one-time-code|totp|recovery/i)
  assert.match(page, /usePasswordChangeForm\(\s*undefined,/)
  assert.match(page, /form="password-update-form"/)
})

test('password-update middleware checks AuthServer-backed session, password, and 2FA state', () => {
  const middleware = readWebSource('middleware/password-update-access.ts')

  assert.match(middleware, /useRequestFetch\(\)/)
  assert.match(middleware, /\$fetch/)
  assert.match(middleware, /api\/bff\/auth\/me/)
  assert.match(middleware, /api\/bff\/auth\/2fa\/sensitive\/password-update\/access/)
  assert.match(middleware, /has_password === true/)
  assert.match(middleware, /navigateTo\('\/profile\/password', \{ replace: true \}\)/)
  assert.match(middleware, /navigateTo\('\/login', \{ replace: true \}\)/)
  assert.doesNotMatch(middleware, /useSecurity|localStorage|sessionStorage|query\.|twoFactorEnabled/)
})

test('the shared form supports page mode without changing the modal factor path', () => {
  const form = readWebSource('components/profile/usePasswordChangeForm.ts')
  const modal = readWebSource('components/profile/PasswordChangeModal.vue')

  assert.match(form, /twoFactorEnabled: Readonly<Ref<boolean \| null>> \| undefined/)
  assert.match(form, /twoFactorEnabled\?\.value !== true/)
  assert.match(modal, /usePasswordChangeForm\(toRef\(props, 'twoFactorEnabled'\)/)
  assert.match(modal, /verificationCode/)
})
