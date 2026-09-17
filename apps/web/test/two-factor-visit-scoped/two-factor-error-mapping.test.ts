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
