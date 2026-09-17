import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..', '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

test('password modal defers field errors until blur or submit', () => {
  const modalSource = readWebSource('components/profile/PasswordChangeModal.vue')
  const formSource = readWebSource('components/profile/usePasswordChangeForm.ts')

  assert.match(modalSource, /:error="displayedCurrentPasswordError"/)
  assert.match(modalSource, /:error="displayedNewPasswordError"/)
  assert.match(modalSource, /:error="displayedConfirmPasswordError"/)
  assert.match(modalSource, /:error="displayedVerificationCodeError"/)
  assert.match(modalSource, /@blur="passwordFieldsTouched\.current = true"/)
  assert.match(modalSource, /@blur="passwordFieldsTouched\.next = true"/)
  assert.match(modalSource, /@blur="passwordFieldsTouched\.confirm = true"/)
  assert.match(modalSource, /@blur="passwordFieldsTouched\.verificationCode = true"/)

  assert.match(formSource, /passwordFieldsTouched\.current \? currentPasswordError\.value \?\? undefined : undefined/)
  assert.match(formSource, /passwordFieldsTouched\.next \? newPasswordError\.value \?\? undefined : undefined/)
  assert.match(formSource, /passwordFieldsTouched\.confirm \? confirmPasswordError\.value \?\? undefined : undefined/)
  assert.match(formSource, /passwordFieldsTouched\.verificationCode \? verificationCodeError\.value \?\? undefined : undefined/)
  assert.match(formSource, /if \(!isPasswordFormValid\.value\) \{\s+showPasswordFormErrors\(\)/)
})

test('password modal can submit an invalid form so the handler reveals all applicable errors', () => {
  const modalSource = readWebSource('components/profile/PasswordChangeModal.vue')

  assert.match(modalSource, /:disabled="isChangingPassword"/)
  assert.doesNotMatch(modalSource, /:disabled="isChangingPassword \|\| !isPasswordFormValid"/)
})

test('password modal resets touched state when it opens and preserves backup-code switching', () => {
  const modalSource = readWebSource('components/profile/PasswordChangeModal.vue')
  const formSource = readWebSource('components/profile/usePasswordChangeForm.ts')

  assert.match(modalSource, /watch\(open, \(isOpen\) => \{\s+if \(!isOpen\) return\s+\s+resetForm\(\)/)
  assert.match(formSource, /passwordFieldsTouched\.current = false/)
  assert.match(formSource, /passwordFieldsTouched\.next = false/)
  assert.match(formSource, /passwordFieldsTouched\.confirm = false/)
  assert.match(formSource, /passwordFieldsTouched\.verificationCode = false/)
  assert.match(formSource, /switchVerificationMode\(mode: PasswordChangeVerificationMode\)/)
  assert.match(formSource, /verificationMode\.value = mode/)
  assert.match(formSource, /passwordFieldsTouched\.verificationCode = false/)
})

test('password modal delegates focus state to the shared form-control utility', () => {
  const modalSource = readWebSource('components/profile/PasswordChangeModal.vue')
  const appConfigSource = readWebSource('app.config.ts')

  // The authenticator and backup-code modes intentionally share one UInput.
  assert.equal((modalSource.match(/<UInput\b/g) ?? []).length, 4)
  assert.doesNotMatch(modalSource, /password-modal-input/)
  assert.doesNotMatch(modalSource, /:deep\(input:focus/)
  assert.match(appConfigSource, /input:\s*\{\s*slots:\s*\{\s*base: 'form-control-focus'/)
})
