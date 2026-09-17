import assert from 'node:assert/strict'
import { test } from 'node:test'
import { extractFunctionBody, readWebSource } from '../logout-session-sync/helpers'

const source = readWebSource('pages/email-verification/challenge.vue')
const setCodeSource = extractFunctionBody(source, 'function setCode')
const autoSubmitSource = source.slice(
  source.indexOf('stopAutoVerification = watch(code'),
  source.indexOf('async function onResend'),
)

test('verification uses eight independent native inputs in two groups of four', () => {
  assert.equal((source.match(/<input\b/g) ?? []).length, 2)
  assert.match(source, /email-verification-code-\$\{index\}/)
  assert.match(source, /maxlength="1"/)
  assert.match(source, /one-time-code/)
  assert.match(source, /spellcheck="false"/)
  assert.match(source, /aria-labelledby="email-verification-code-label"/)
  assert.equal((source.match(/v-for="index in 4"/g) ?? []).length, 2)
  assert.match(source, /codeCharacters\[index - 1\]/)
  assert.match(source, /codeCharacters\[index \+ 3\]/)
  assert.match(source, /assignCodeInputRef\(element, index - 1\)/)
  assert.match(source, /assignCodeInputRef\(element, index \+ 3\)/)
  assert.match(source, /@click="handleCodeInputClick\(index - 1\)"/)
  assert.match(source, /@click="handleCodeInputClick\(index \+ 3\)"/)
})

test('focused input identifies one active box without making every box an error', () => {
  assert.match(source, /const isCodeInputFocused = ref\(false\)/)
  assert.match(source, /const activeCodeIndex = ref\(0\)/)
  assert.match(source, /activeCodeIndex === index - 1/)
  assert.match(source, /activeCodeIndex === index \+ 3/)
  assert.match(source, /@focus="handleCodeInputFocus\(index - 1\)"/)
  assert.match(source, /@focus="handleCodeInputFocus\(index \+ 3\)"/)
  assert.match(source, /@blur="handleCodeInputBlur"/)
  assert.match(source, /code-box-active/)
  assert.match(source, /code-box-invalid': isCodeInvalid && isCodeInputFocused/)
  assert.match(source, /focusCodeInput\(nextIndex\)/)
})

test('input hygiene preserves the current case-sensitive alphanumeric contract', () => {
  assert.match(setCodeSource, /replace\(\/\[\^a-zA-Z0-9\]\/g, ''\)/)
  assert.match(setCodeSource, /slice\(0, 8\)/)
  assert.doesNotMatch(setCodeSource, /toLowerCase|toUpperCase/)
  assert.match(source, /pattern="\[A-Za-z0-9\]"/)
  assert.match(source, /@keydown="preventInvalidKey\(\$event, index - 1\)"/)
  assert.match(source, /@keydown="preventInvalidKey\(\$event, index \+ 3\)"/)
  assert.match(source, /@paste="handleCodePaste\(\$event, index - 1\)"/)
})

test('auto-submit is client-only, single-flight, and revision guarded', () => {
  assert.ok(autoSubmitSource.length > 0, 'auto-submit watcher must exist')
  assert.match(autoSubmitSource, /!isClientReady/)
  assert.match(autoSubmitSource, /hasValidCode\(\)/)
  assert.match(autoSubmitSource, /isVerifying\.value/)
  assert.match(autoSubmitSource, /isResending\.value/)
  assert.match(autoSubmitSource, /isCompleting\.value/)
  assert.match(autoSubmitSource, /lastAutoAttemptedRevision === codeEditRevision/)
  assert.match(autoSubmitSource, /lastAutoAttemptedRevision = codeEditRevision/)
  assert.match(autoSubmitSource, /void onSubmit\(\)/)
  assert.match(source, /@submit\.prevent="onSubmit"/)
})

test('resend clears stale code and the page never exposes challenge credentials', () => {
  assert.match(source, /if \(response\.status === 'ok'\) \{[\s\S]*?setCode\(''\)/)
  assert.match(source, /to="\/login"[\s\S]*?replace/)
  assert.doesNotMatch(source, /challenge_token|access_token|refresh_token|token_hash/)
})

test('status/email transport is explicitly whitelisted for email verification only', () => {
  const pluginSource = readWebSource('server/plugins/challenge-status.ts')
  const bffSource = readWebSource('server/api/bff/auth/challenge/index.get.ts')

  for (const statusSource of [pluginSource, bffSource]) {
    assert.match(statusSource, /email\?: string/)
    assert.match(statusSource, /response\.email !== undefined[\s\S]*?email_verification_login/)
    assert.doesNotMatch(statusSource, /JSON\.stringify\(response\)|return response/)
  }
})
