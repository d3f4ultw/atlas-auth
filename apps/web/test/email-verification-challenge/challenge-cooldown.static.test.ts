import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractFunctionBody, readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('pages/email-verification/challenge.vue')
const startCooldownSource = extractFunctionBody(source, 'function startResendCooldown')
const resendSource = extractFunctionBody(source, 'async function onResend')

const mountedStart = source.indexOf('onMounted(() =>')
const errorMessagesStart = source.indexOf('const errorMessages')
const bootstrapApplicationStart = source.indexOf('if (challengeBootstrapError.value)')
const mountedSource = source.slice(mountedStart, errorMessagesStart)
const setupBeforeMountedSource = source.slice(bootstrapApplicationStart, mountedStart)
const cleanupSource = source.slice(source.indexOf('onBeforeUnmount(() =>'), source.indexOf('async function applyChallengeBootstrap'))

test('registration-origin cooldown starts at zero before hydration', () => {
  assert.match(source, /const resendCooldownRemaining\s*=\s*ref\(0\)/)
})

test('codeSent=1 startup is owned by onMounted and requires valid bootstrap', () => {
  assert.ok(mountedStart >= 0, 'registration cooldown must be initialized from onMounted')
  assert.match(
    mountedSource,
    /if \(bootstrapState\.value === 'valid' && route\.query\.codeSent === '1'\)\s*\{\s*startResendCooldown\(RESEND_COOLDOWN_SECONDS\)/,
  )
})

test('setup does not mutate cooldown state before mount', () => {
  assert.doesNotMatch(
    setupBeforeMountedSource,
    /startResendCooldown\(RESEND_COOLDOWN_SECONDS\)/,
    'the initial registration cooldown must not start during setup/hydration',
  )
})

test('codeSent=0 has no automatic registration cooldown path', () => {
  assert.doesNotMatch(mountedSource, /codeSent\s*===\s*'0'/)
  assert.doesNotMatch(mountedSource, /route\.query\.codeSent\s*!==\s*'0'/)
})

test('successful resend preserves immediate local cooldown startup', () => {
  assert.match(resendSource, /if \(response\.status === 'ok'\)/)
  assert.match(
    resendSource,
    /response\.status === 'ok'[\s\S]*?startResendCooldown\(/,
  )
})

test('successful resend honors retryAfterSeconds and retains the 180-second fallback', () => {
  assert.match(
    resendSource,
    /typeof response\.retryAfterSeconds === 'number' && response\.retryAfterSeconds > 0\s*\?\s*response\.retryAfterSeconds\s*:\s*RESEND_COOLDOWN_SECONDS/,
  )
  assert.match(source, /const RESEND_COOLDOWN_SECONDS = 180/)
})

test('starting a cooldown clears and nulls any existing interval first', () => {
  const clearIndex = startCooldownSource.indexOf('clearInterval(resendCooldownTimer)')
  const nullIndex = startCooldownSource.indexOf('resendCooldownTimer = null')
  const assignmentIndex = startCooldownSource.indexOf('resendCooldownRemaining.value = seconds')

  assert.ok(clearIndex >= 0)
  assert.ok(nullIndex > clearIndex)
  assert.ok(assignmentIndex > nullIndex)
})

test('countdown reaches zero and never becomes negative', () => {
  assert.match(startCooldownSource, /if \(resendCooldownRemaining\.value <= 1\)/)
  assert.match(startCooldownSource, /resendCooldownRemaining\.value = 0/)
  assert.match(startCooldownSource, /resendCooldownRemaining\.value -= 1/)
})

test('unmount uses page-local cleanup that clears, nulls, and resets the timer', () => {
  assert.match(
    cleanupSource,
    /onBeforeUnmount\(\(\)\s*=>\s*\{[\s\S]*?stopAutoVerification\?\.\(\)[\s\S]*?stopResendCooldown\(\)\s*\}\)/,
  )

  const stopSource = extractFunctionBody(source, 'function stopResendCooldown')
  assert.match(stopSource, /clearInterval\(resendCooldownTimer\)/)
  assert.match(stopSource, /resendCooldownTimer = null/)
  assert.match(stopSource, /resendCooldownRemaining\.value = 0/)
})

test('challenge bootstrap remains SSR-enabled and request-local', () => {
  assert.match(
    source,
    /useAsyncData<unknown>\('email-verification-challenge-bootstrap'[\s\S]*?server:\s*true/,
  )
  assert.match(source, /if \(import\.meta\.server\)/)
})

test('verification form remains SSR-rendered without ClientOnly', () => {
  assert.match(source, /v-else-if="bootstrapState === 'valid'"/)
  assert.doesNotMatch(source, /<ClientOnly\b/)
})
