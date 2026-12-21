import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolve } from 'node:path'

const PAGE_PATH = resolve(
  import.meta.dirname,
  '..',
  '..',
  'pages/profile/authentication/two-factor.vue',
)

function readPageSource(): string {
  return readFileSync(PAGE_PATH, 'utf8')
}

function extractEnrollmentTemplate(source: string): string {
  const start = source.indexOf("<template v-else-if=\"step === 'enrolling'\">")
  const end = source.indexOf('<!-- ═══ Recovery codes', start)

  assert.ok(start >= 0, 'enrollment template must remain present')
  assert.ok(end > start, 'enrollment template must end before recovery codes')

  return source.slice(start, end)
}

test('enrollment setup renders only the two instructional steps in one card', () => {
  const source = readPageSource()
  const enrollment = extractEnrollmentTemplate(source)
  const setupSteps = source.slice(
    source.indexOf('const setupSteps = computed'),
    source.indexOf('const verificationCode = computed'),
  )

  assert.equal((enrollment.match(/<UCard\b/g) ?? []).length, 1)
  assert.match(setupSteps, /setup\.steps\.install/)
  assert.match(setupSteps, /setup\.steps\.scan/)
  assert.doesNotMatch(setupSteps, /setup\.steps\.verify/)
  assert.match(enrollment, /lg:grid-cols-\[minmax\(0,1fr\)_13rem\]/)
  assert.match(enrollment, /size-\[13rem\]/)
  assert.match(enrollment, /size-\[11\.5rem\]/)
  assert.match(enrollment, /border-t border-border-subtle/)
})

test('enrollment keeps the existing QR and verification behavior contracts', () => {
  const source = readPageSource()

  assert.match(source, /QRCode\.toDataURL\(uri/)
  assert.match(source, /errorCorrectionLevel: 'M'/)
  assert.match(source, /margin: 4/)
  assert.match(source, /width: 320/)
  assert.match(source, /enrollTwoFactor\(\)/)
  assert.match(source, /confirmTwoFactor\(code\)/)
  assert.match(source, /@complete="handleConfirm"/)
  assert.match(source, /@click="copySecret"/)
  assert.match(source, /@click="cancelEnrollment"/)
  assert.match(source, /:length="6"/)
  assert.match(source, /type="number"/)
  assert.match(source, /\botp\b/)
})
