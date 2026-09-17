import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const WEB_ROOT = resolve(import.meta.dirname, '..')

function readWebSource(relativePath: string): string {
  return readFileSync(resolve(WEB_ROOT, relativePath), 'utf8')
}

test('standard Nuxt UI controls use one shared focus utility with blue primary', () => {
  const appConfig = readWebSource('app.config.ts')
  const utilities = readWebSource('app/design-system/utilities.css')

  assert.match(appConfig, /primary: 'blue'/)
  assert.match(appConfig, /input:\s*\{\s*slots:\s*\{\s*base: 'form-control-focus'/)
  assert.match(appConfig, /pinInput:\s*\{\s*slots:\s*\{\s*root: 'form-control-focus-group',\s*base: 'form-control-focus'/)
  assert.match(appConfig, /select:\s*\{\s*slots:\s*\{\s*base: 'form-control-focus'/)
  assert.match(appConfig, /selectMenu:\s*\{\s*slots:\s*\{\s*base: 'form-control-focus'/)

  const utilityStart = utilities.indexOf('Shared form-control focus state')
  const legacyStart = utilities.indexOf('Legacy .input alias')
  assert.ok(utilityStart >= 0)
  assert.ok(legacyStart > utilityStart)

  const focusUtility = utilities.slice(utilityStart, legacyStart)
  assert.match(focusUtility, /\.form-control-focus:not\(:disabled\)\[aria-invalid='true'\]/)
  assert.match(focusUtility, /--tw-ring-color: var\(--color-error\) !important;/)
  assert.match(focusUtility, /box-shadow: none !important;/)
  assert.match(focusUtility, /outline: 2px solid var\(--color-link-focus\) !important;/)
  assert.match(focusUtility, /outline: 2px solid var\(--color-error\) !important;/)
  assert.match(focusUtility, /form-control-focus-group\[aria-invalid='true'\] \.form-control-focus/)
  assert.doesNotMatch(focusUtility, /var\(--color-accent\)|var\(--color-accent-soft\)/)
})

test('auth submit buttons use the blue primary semantic without changing button structure', () => {
  const login = readWebSource('pages/login.vue')
  const register = readWebSource('pages/register.vue')
  const utilities = readWebSource('app/design-system/utilities.css')

  assert.match(login, /color="primary"[\s\S]*?class="btn-auth-blue mt-1"/)
  assert.match(register, /color="primary"[\s\S]*?class="btn-auth-blue mt-1"/)
  assert.doesNotMatch(login, /class="btn-cream mt-1"/)
  assert.doesNotMatch(register, /class="btn-cream mt-1"/)
  assert.match(utilities, /\.btn-auth-blue[\s\S]*?background-color: var\(--ui-primary\)/)
})

test('focus tokens are blue in both themes and keep existing semantic aliases aligned', () => {
  const tokens = readWebSource('assets/css/main.css')

  assert.equal((tokens.match(/--color-link-focus: #60a5fa;/g) ?? []).length, 2)
  assert.doesNotMatch(tokens, /\.light[\s\S]*--color-link-focus: #BE123C/)
  assert.match(tokens, /--color-border-focus: var\(--color-link-focus\)/)
  assert.match(tokens, /--color-input-focus: var\(--color-link-focus\)/)
  assert.match(tokens, /--color-focus: var\(--color-link-focus\)/)
  assert.match(tokens, /--ui-primary: var\(--color-link-focus\) !important/)
})

test('light primary actions stay blue while navigation keeps active and muted states', () => {
  const tokens = readWebSource('assets/css/main.css')
  const authenticatedLayout = readWebSource('layouts/authenticated.vue')
  const navSidebar = readWebSource('components/NavSidebar.vue')

  assert.match(tokens, /--color-link: var\(--color-link-focus\)/)
  assert.match(tokens, /--color-auth-primary: var\(--color-link-focus\)/)
  assert.match(tokens, /--color-auth-primary-focus: var\(--color-link-focus\)/)
  assert.match(tokens, /--color-profile-active: var\(--color-foreground\)/)
  assert.match(authenticatedLayout, /--atlas-light-nav-text: color-mix\(in srgb, var\(--color-foreground-muted\) 68%, var\(--color-background\) 32%\)/)
  assert.match(authenticatedLayout, /--atlas-light-nav-icon: color-mix\(in srgb, var\(--color-foreground-subtle\) 66%, var\(--color-background\) 34%\)/)
  assert.match(authenticatedLayout, /--atlas-light-nav-accent: var\(--color-foreground\)/)
  assert.match(authenticatedLayout, /a\[href="\/dashboard"\]\[aria-current="page"\][\s\S]*?background: var\(--atlas-light-nav-selected\) !important;/)
  assert.match(navSidebar, /a\[aria-current="page"\] \[data-slot="linkLeadingIcon"\][\s\S]*?color: inherit;/)
  assert.doesNotMatch(navSidebar, /a\[aria-current="page"\] svg\)/)
})

test('standard local focus overrides are removed while segmented behavior stays local', () => {
  const passwordModal = readWebSource('components/profile/PasswordChangeModal.vue')
  const challenge = readWebSource('pages/2fa/challenge.vue')
  const sensitiveReauth = readWebSource('components/profile/SensitiveTwoFactorReauthModal.vue')
  const enrollment = readWebSource('pages/profile/authentication/two-factor.vue')
  const emailVerification = readWebSource('pages/email-verification/challenge.vue')

  assert.doesNotMatch(passwordModal, /password-modal-input|:deep\(input:focus/)
  assert.doesNotMatch(challenge, /recovery-code :deep\(input:focus\)/)
  assert.doesNotMatch(sensitiveReauth, /reauth-recovery-input :deep\(input:focus\)/)
  assert.doesNotMatch(sensitiveReauth, /ring-0 shadow-none focus:ring-0 focus-visible:ring-0/)
  assert.doesNotMatch(enrollment, /focus:border-accented/)

  for (const source of [emailVerification, challenge, sensitiveReauth]) {
    assert.match(source, /box-shadow: none !important;/)
    assert.match(source, /outline: 2px solid var\(--color-link-focus\) !important;/)
  }

  assert.match(emailVerification, /code-box-active\.code-box-invalid[\s\S]*?outline: 2px solid var\(--color-error\) !important;/)
  assert.match(challenge, /code-box-active\.code-box-invalid[\s\S]*?outline: 2px solid var\(--color-error\) !important;/)
  assert.doesNotMatch(focuslessSegmentedSource(sensitiveReauth), /aria-invalid/)
})

function focuslessSegmentedSource(source: string): string {
  const start = source.indexOf('.reauth-code-box')
  const end = source.indexOf('.secondary-link', start)
  return source.slice(start, end)
}
