import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const REPO_ROOT = resolve(import.meta.dirname, '..', '..', '..', '..')

function readRepoSource(relativePath: string): string {
  return readFileSync(resolve(REPO_ROOT, relativePath), 'utf8')
}

test('AuthServer SERVER_ERROR is exposed as an upstream BFF failure', () => {
  const errors = readRepoSource('apps/web/server/utils/errors.ts')

  assert.match(
    errors,
    /case AuthErrorCode\.SERVER_ERROR:\s*return \{ bffCode: BffErrorCode\.UPSTREAM_AUTH_ERROR, status: 503 \}/,
  )
})

test('AuthServer and BFF SERVER_ERROR namespaces cannot collide', () => {
  const authClient = readRepoSource('apps/web/server/utils/auth-client.ts')
  const errors = readRepoSource('apps/web/server/utils/errors.ts')

  assert.match(authClient, /SERVER_ERROR\s*=\s*'AUTH_SERVER_ERROR'/)
  assert.match(errors, /SERVER_ERROR\s*=\s*'SERVER_ERROR'/)
})

test('login maps AuthServer failures while retaining genuine BFF SERVER_ERROR pass-through', () => {
  const login = readRepoSource('apps/web/server/api/bff/auth/login.post.ts')
  const authClient = readRepoSource('apps/web/server/utils/auth-client.ts')

  assert.match(login, /Object\.values\(BffErrorCode\)[\s\S]*Object\.values\(AuthErrorCode\)[\s\S]*mapAuthErrorToBff/)
  assert.match(authClient, /Object\.defineProperty\(err, 'authMessage',[\s\S]*enumerable: false/)
  assert.doesNotMatch(login, /authMessage/)
})

test('logout maps typed AuthServer SERVER_ERROR and preserves BFF-owned errors', () => {
  const logout = readRepoSource('apps/web/server/api/bff/auth/logout.post.ts')

  assert.match(logout, /Object\.values\(BffErrorCode\)[\s\S]*statusMessage === AuthErrorCode\.SERVER_ERROR[\s\S]*mapAuthErrorToBff/)
  assert.match(logout, /clearBffSession\(event\)[\s\S]*sendBffError\(event, mapped\.bffCode, mapped\.status\)/)
})

test('missing active visit remains a dedicated forbidden BFF error', () => {
  const errors = readRepoSource('apps/web/server/utils/errors.ts')

  assert.match(
    errors,
    /case AuthErrorCode\.TWO_FACTOR_VISIT_REQUIRED:\s*return \{ bffCode: BffErrorCode\.TWO_FACTOR_VISIT_REQUIRED, status: 403 \}/,
  )
})

test('the modal distinguishes an unavailable service from an ended visit', () => {
  const modal = readRepoSource('apps/web/components/profile/SensitiveTwoFactorReauthModal.vue')

  assert.match(modal, /UPSTREAM_AUTH_ERROR: 'profile\.authentication\.twoFactor\.errors\.serviceUnavailable'/)
  assert.match(modal, /SERVER_ERROR: 'profile\.authentication\.twoFactor\.errors\.generic'/)
  assert.match(modal, /getBffErrorCode\(error\) === 'TWO_FACTOR_VISIT_REQUIRED'/)
})
